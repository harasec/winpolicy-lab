# On the first domain controller: wait until it also receives changes from the second one.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:ADPS_LoadDefaultDrive = 0
$partitions = @((Get-ADRootDSE -Server localhost).namingContexts).Count
$deadline = [DateTime]::UtcNow.AddMinutes(5)
while ($true) {
    # Windows would look for a new partner only every 15 minutes.
    [void](repadmin.exe /kcc localhost)
    # The column names are translated. Column 7 counts the failures, and column 9 is the time of the last success.
    $links = @(repadmin.exe /showrepl localhost /csv | ConvertFrom-Csv -Header (0..13) |
        Where-Object { $_.'0' -eq 'showrepl_INFO' -and $_.'7' -eq '0' -and $_.'9' -like '20*' })
    if ($links.Count -ge $partitions) { break }
    if ([DateTime]::UtcNow -gt $deadline) { throw "Only $($links.Count) of $partitions partitions arrive from the second domain controller." }
    Start-Sleep -Seconds 10
}
"$partitions partitions arrive from the second domain controller"
