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
$clock = [Diagnostics.Stopwatch]::StartNew()
while ($true) {
    # The service reads its connections from the directory at the start. If that fails, it tries again only after
    # five minutes, and no file arrives until then.
    $poll = try {
        $answer = Invoke-CimMethod -Namespace root\microsoftdfs -ClassName DfsrConfig -MethodName PollDsNow `
            -Arguments @{DcDnsName="$env:COMPUTERNAME.$domain"} -ErrorAction Stop
        "$($answer.ReturnValue)"
    } catch { "$_" }
    # Without this request the files still arrive, only later. So report a failure, but go on.
    if (!$Wait) { "$env:COMPUTERNAME left its mark in SYSVOL (PollDsNow: $poll)"; break }
    $arrived = @(Get-ChildItem -LiteralPath $folder -Filter 'lab-mark-*.txt' |
        Where-Object { $_.BaseName -ne "lab-mark-$env:COMPUTERNAME" -and "$(Get-Content -LiteralPath $_.FullName -ErrorAction SilentlyContinue)" -eq $Stamp })
    if ($arrived.Count) {
        "SYSVOL of $env:COMPUTERNAME receives the other domain controller after $([int]$clock.Elapsed.TotalSeconds) s (PollDsNow: $poll)"
        break
    }
    if ($clock.Elapsed.TotalMinutes -gt 10) { throw "No change of SYSVOL arrives from the other domain controller (PollDsNow: $poll)." }
    Start-Sleep -Seconds 10
}
