# The regular check for settings that moved since the last run or do not meet the definition.
function Format-DriftValue {
    param($Value)
    # One text for one value, so that no two values look alike in the file.
    if ($null -eq $Value) { return '' }
    if ($Value -is [array]) {
        $parts = foreach ($entry in $Value) { Format-DriftValue $entry }
        return '[' + ($parts -join ', ') + ']'
    }
    if ($Value -is [string]) { return '"' + $Value.Replace('"','""') + '"' }
    [string]$Value
}

function Get-DriftRecord {
    param($Selection)
    $texts = @{}
    foreach ($item in $Selection.Items) { $texts[$item.id] = $item.description }
    foreach ($result in Get-PolicyResult $Selection.Items -Effective) {
        $actual = $result.Actual
        if ($result.Type -eq 'right' -and $actual -is [array]) {
            # Windows may list the same accounts in another order.
            $actual = [string[]]$actual.Clone()
            [Array]::Sort($actual,[StringComparer]::Ordinal)
        }
        [pscustomobject]@{
            Ref=$result.Ref; Id=$result.Id; Description=$texts[$result.Id]; Status=$result.Status
            Actual=(Format-DriftValue $actual); Desired=(Format-DriftValue $result.Desired)
        }
    }
}

function Get-DriftFile {
    param($Folder)
    $pattern = '\Apolicy-' + [regex]::Escape([Environment]::MachineName) + '-\d{8}T\d{9}Z\.csv\z'
    Get-ChildItem -LiteralPath $Folder -File | Where-Object Name -match $pattern | Sort-Object Name | Select-Object -Last 1
}

function Get-DriftFileName {
    # The Japanese calendar would turn 2026 into 08.
    $time = [DateTime]::UtcNow.ToString("yyyyMMdd'T'HHmmssfff'Z'",[Globalization.CultureInfo]::InvariantCulture)
    "policy-$([Environment]::MachineName)-$time.csv"
}

function Read-DriftState {
    param($Path)
    $state = @{}
    foreach ($row in Import-Csv -LiteralPath $Path -Encoding UTF8) {
        # A broken file must not count as a first run.
        if (!$row.Id -or !$row.Status -or $null -eq $row.Actual -or $state.ContainsKey($row.Id)) { throw "Broken state file: $Path" }
        $state[$row.Id] = $row
    }
    if (!$state.Count) { throw "Empty state file: $Path" }
    $state
}

function Write-DriftState {
    param($Path, $Records)
    $lines = $Records | Select-Object @{n='Ref';e={ Format-CsvCell $_.Ref }},Id,@{n='Description';e={ Format-CsvCell $_.Description }},Status,Actual,Desired |
        ConvertTo-Csv -NoTypeInformation
    # Only a complete file gets the name that the next run looks for.
    $temp = Join-Path ([IO.Path]::GetDirectoryName($Path)) ([IO.Path]::GetRandomFileName())
    try {
        [IO.File]::WriteAllText($temp,(($lines -join "`r`n") + "`r`n"),[Text.UTF8Encoding]::new($true))
        [IO.File]::Move($temp,$Path)
    } finally { [IO.File]::Delete($temp) }
}

function Compare-DriftRecord {
    param($Records, $Before)
    foreach ($record in $Records) {
        $old = $Before[$record.Id]
        # -eq follows the culture and can call two different values equal.
        $changed = $old -and !($record.Status.Equals($old.Status,[StringComparison]::Ordinal) -and
            $record.Actual.Equals($old.Actual,[StringComparison]::Ordinal))
        if (!$changed -and $record.Status -ne 'NonCompliant') { continue }
        [pscustomobject]@{
            Ref=$record.Ref; Id=$record.Id; Description=$record.Description
            Change=$(if ($changed) { 'Changed' } else { 'NonCompliant' })
            PreviousStatus=$old.Status; Previous=$old.Actual; Status=$record.Status; Actual=$record.Actual; Desired=$record.Desired
        }
    }
}

function Format-DriftList {
    param([object[]]$Id)
    if (!$Id.Count) { return '0' }
    $names = @($Id | Select-Object -First 20) -join ', '
    if ($Id.Count -gt 20) { $names += ", and $($Id.Count - 20) more" }
    "$($Id.Count) ($names)"
}

function Get-DriftNote {
    param($Records, $Before)
    if (!$Before.Count) { return 'Not compared: no earlier state of this computer in the folder.' }
    $new = @($Records | Where-Object { !$Before.ContainsKey($_.Id) } | ForEach-Object { $_.Id })
    # An item with the id "keys" would hide the property.
    $gone = @($Before.get_Keys() | Where-Object { $_ -notin $Records.Id } | Sort-Object)
    if ($new.Count -or $gone.Count) { "Not compared: new $(Format-DriftList $new), gone $(Format-DriftList $gone)." }
}

function Get-DriftSummary {
    param($Path, $Records, $Rows, $Note, $Exceptions)
    $lines = @(
        if ($Rows.Count) { 'Policy drift found.' } elseif (!$Note) { 'No policy drift.' }
        "Checked $($Records.Count) settings.$(if ($Exceptions) { " Exceptions, not checked: $Exceptions." })"
        if ($Rows.Count) {
            "Changed since the last run: $(Format-DriftList @($Rows | Where-Object Change -eq Changed | ForEach-Object { $_.Id }))"
            "Non-compliant: $(Format-DriftList @($Rows | Where-Object Status -eq NonCompliant | ForEach-Object { $_.Id }))"
        }
        if ($Note) { $Note }
        "State file: $Path"
    )
    $lines -join "`r`n"
}

function Write-DriftEvent {
    param([int]$Id, [Diagnostics.EventLogEntryType]$Type, [string]$Message)
    if (![Diagnostics.EventLog]::SourceExists('WinPolicy')) { [Diagnostics.EventLog]::CreateEventSource('WinPolicy','Application') }
    [Diagnostics.EventLog]::WriteEntry('WinPolicy',$Message,$Type,$Id)
}
