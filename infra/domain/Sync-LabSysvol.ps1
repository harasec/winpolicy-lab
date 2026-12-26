# Leave a mark in the SYSVOL of this domain controller, and optionally wait for the mark of another one.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Stamp, [switch]$Wait)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:ADPS_LoadDefaultDrive = 0
$domain = (Get-ADDomain -Server localhost).DNSRoot
# Use the local copy, because the path with the name of the domain may lead to another domain controller.
$folder = Join-Path (Get-SmbShare -Name SYSVOL).Path "$domain\scripts"
Set-Content -LiteralPath "$folder\lab-mark-$env:COMPUTERNAME.txt" -Value $Stamp
$deadline = [DateTime]::UtcNow.AddMinutes(10)
while ($true) {
    # The service reads its connections from the directory at the start. If that fails, it tries again only after
    # five minutes, and no file arrives until then.
    [void](Invoke-CimMethod -Namespace root\microsoftdfs -ClassName DfsrConfig -MethodName PollDsNow `
        -Arguments @{DcDnsName="$env:COMPUTERNAME.$domain"} -ErrorAction SilentlyContinue)
    if (!$Wait) { break }
    $arrived = @(Get-ChildItem -LiteralPath $folder -Filter 'lab-mark-*.txt' |
        Where-Object { $_.BaseName -ne "lab-mark-$env:COMPUTERNAME" -and "$(Get-Content -LiteralPath $_.FullName -ErrorAction SilentlyContinue)" -eq $Stamp })
    if ($arrived.Count) { "SYSVOL of $env:COMPUTERNAME receives the changes of the other domain controller"; break }
    if ([DateTime]::UtcNow -gt $deadline) { throw 'No change of SYSVOL arrives from the other domain controller.' }
    Start-Sleep -Seconds 10
}
