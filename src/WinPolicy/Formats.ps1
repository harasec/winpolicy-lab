# Match by position and skip per-user SIDs even when the exclusion field is empty.
$script:field = '(?:"(?:[^"]|"")*"|[^",]*)'
$script:auditRow = '(?i)^(?<prefix>' + $script:field + ',(?!"?S-1-)(?:' + $script:field + ',){2}"?(?<guid>' +
    $script:guidPattern + ')"?,)' + $script:field + ',(?:"")?,"?(?<setting>[0-4])"?\s*$'

function Get-AuditEncoding {
    param($Path)
    $stream = [IO.File]::OpenRead($Path)
    try {
        $first = $stream.ReadByte()
        $second = $stream.ReadByte()
        if ($first -eq 255 -and $second -eq 254) { return [Text.Encoding]::Unicode }
        if ($first -eq 254 -and $second -eq 255) { return [Text.Encoding]::BigEndianUnicode }
        if ($first -eq 239 -and $second -eq 187 -and $stream.ReadByte() -eq 191) {
            return [Text.UTF8Encoding]::new($true)
        }
        if ([Text.Encoding]::Default.CodePage -eq 65001) { return [Text.UTF8Encoding]::new($false) }
        [Text.Encoding]::Default
    } finally { $stream.Dispose() }
}

function Read-AuditMap {
    param($Path)
    $values = @{}
    foreach ($line in [IO.File]::ReadAllLines($Path,(Get-AuditEncoding $Path))) {
        if ($line -match $script:auditRow) {
            $guid = $Matches.guid
            if ($values.ContainsKey($guid)) { throw "Duplicate system audit row: $guid" }
            $values[$guid] = [int]$Matches.setting
        }
    }
    if (!$values.Count) { throw 'No system audit GUIDs in audit backup.' }
    $values
}

function Write-AuditOverlay {
    param($Source, $Items, $Path)
    $changes = @{}
    foreach ($item in $Items) { $changes[$item.guid] = $item.value }
    $labels = @('No Auditing','Success','Failure','Success and Failure')
    $encoding = Get-AuditEncoding $Source
    $lines = foreach ($line in [IO.File]::ReadAllLines($Source,$encoding)) {
        if ($line -match $script:auditRow -and $changes.ContainsKey($Matches.guid)) {
            $setting = $changes[$Matches.guid]
            "$($Matches.prefix)$($labels[$setting]),,$setting"
            $changes.Remove($Matches.guid)
        } else { $line }
    }
    if ($changes.Count) { throw "Missing audit rows: $($changes.Keys)" }
    [IO.File]::WriteAllText($Path, ($lines -join "`r`n") + "`r`n", $encoding)
}

function Read-Security {
    param($Path)
    $section = ''
    $values = @{}
    foreach ($line in [IO.File]::ReadAllLines($Path, [Text.Encoding]::Default)) {
        if ($line -match '^\s*\[([^\]]+)\]') { $section = $Matches[1] }
        elseif ($section -in 'System Access','Registry Values' -and $line -match '^\s*([^=]+?)\s*=\s*(.*?)\s*$') {
            $values[$Matches[1]] = $Matches[2]
        }
    }
    $values
}

function Get-SecurityTemplate {
    param($Items, $Original)
    $system = @($Items | Where-Object section -eq 'System Access')
    $registry = @($Items | Where-Object section -eq 'Registry Values')
    '[Unicode]'
    'Unicode=yes'
    '[Version]'
    'signature="$CHICAGO$"'
    'Revision=1'
    if ($system.Count) {
        '[System Access]'
        $names = @($system | ForEach-Object { $_.name })
        if ($null -ne $Original) {
            if ($names | Where-Object { $_ -in $script:lockoutKeys }) { $names += $script:lockoutKeys }
            foreach ($name in $names | Select-Object -Unique) {
                if ($Original[$name] -notmatch '\A-?[0-9]+\z') { throw "Missing or invalid backup for $name" }
                "$name = $($Original[$name])"
            }
        } else {
            foreach ($item in $system) { "$($item.name) = $($item.value)" }
        }
    }
    if ($registry.Count) {
        '[Registry Values]'
        foreach ($item in $registry) {
            $name = "MACHINE\$($item.key)\$($item.name)"
            if ($null -eq $Original) { "$name=4,$($item.value)" }
            elseif ($Original.ContainsKey($name)) { "$name=$($Original[$name])" }
        }
    }
}

function ConvertTo-LgpoValue {
    param($Record)
    $data = $Record.Data
    switch ($Record.Type) {
        4 {
            if ($data.Length -ne 4) { throw 'Expected a 4-byte DWORD.' }
            return 'DWORD:' + [BitConverter]::ToUInt32($data,0)
        }
        11 {
            if ($data.Length -ne 8) { throw 'Expected an 8-byte QWORD.' }
            return 'QWORD:' + [BitConverter]::ToUInt64($data,0)
        }
        3 { return 'BINARY:' + [BitConverter]::ToString($data).Replace('-',',') }
        1 { $prefix = 'SZ:' }
        2 { $prefix = 'EXSZ:' }
        7 { $prefix = 'MULTISZ:' }
        default { throw "Unsupported registry type $($Record.Type)." }
    }

    $text = [Text.UnicodeEncoding]::new($false,$false,$true).GetString($data)
    $terminator = if ($Record.Type -eq 7) { "`0`0" } else { "`0" }
    if (!$text.EndsWith($terminator,[StringComparison]::Ordinal)) { throw 'Missing string terminator.' }
    $value = $text.Substring(0,$text.Length - $terminator.Length)
    if ($Record.Type -eq 7) {
        if ($value -match '\A\x00|\x00\x00|\x00\z') { throw 'Empty MULTISZ element.' }
    } elseif ($value.Contains("`0")) { throw 'Embedded string terminator.' }

    # Escape literal backslashes before inserting escapes and MULTISZ separators.
    return $prefix + $value.Replace('\','\\').Replace("`r",'\r').Replace("`n",'\n').Replace("`0",'\0')
}

function ConvertTo-LgpoEntry {
    param($Records)
    foreach ($row in $Records) {
        $key = $row.Key
        $name = $row.Name
        if (!$name.Length) { $name = '(Default)' }
        try {
            if ($key -match '[\r\n]' -or $name -match '[\r\n]') { throw 'Line break in key or value name.' }
            if ($row.Size -ne $row.Data.Length) { throw 'Invalid data size.' }
            if ($name -match '^\*\*del\.(.+)$') {
                $name = $Matches[1]
                $action = 'DELETE'
            } elseif ($name.Equals('**delvals.',[StringComparison]::OrdinalIgnoreCase)) {
                $name = '*'
                $action = 'DELETEALLVALUES'
            } elseif ($name.StartsWith('**',[StringComparison]::Ordinal)) {
                throw 'Unsupported registry directive.'
            } else {
                $action = ConvertTo-LgpoValue $row
            }
            "Computer`r`n$key`r`n$name`r`n$action"
        } catch {
            $target = Format-PolicyRecordName $key $row.Name
            throw "Cannot convert registry.pol record '$target': $_"
        }
    }
}

function Write-UnicodePolicy {
    param($Path, [string[]]$Lines)
    [IO.File]::WriteAllText($Path, ($Lines -join "`r`n") + "`r`n", [Text.Encoding]::Unicode)
}
