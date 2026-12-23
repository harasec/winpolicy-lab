# Match by position and skip per-user SIDs even when the exclusion field is empty.
$script:field = '(?:"(?:[^"]|"")*"|[^",]*)'
$script:auditRow = '(?i)^(?<prefix>' + $script:field + ',(?!"?S-1-)(?:' + $script:field + ',){2}"?(?<guid>' +
    $script:guidPattern + ')"?,)' + $script:field + ',(?:"")?,"?(?<setting>[0-4])"?\s*$'
$script:auditLabels = @('No Auditing','Success','Failure','Success and Failure')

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
    foreach ($item in $Items) { $changes[$item.guid] = $item }
    $encoding = Get-AuditEncoding $Source
    $lines = foreach ($line in [IO.File]::ReadAllLines($Source,$encoding)) {
        if ($line -match $script:auditRow -and $changes.ContainsKey($Matches.guid)) {
            $change = $changes[$Matches.guid]
            $setting = $change.value
            if ($change.accept.include) {
                $setting = ([int]$Matches.setting -band 3) -bor $setting
            }
            "$($Matches.prefix)$($script:auditLabels[$setting]),,$setting"
            $changes.Remove($Matches.guid)
        } else { $line }
    }
    if ($changes.Count) { throw "Missing audit rows: $($changes.Keys)" }
    [IO.File]::WriteAllText($Path, ($lines -join "`r`n") + "`r`n", $encoding)
}

function Read-Security {
    param($Path, [switch]$AllowMissingRights)
    $section = ''
    $values = @{Rights=@{}}
    foreach ($line in [IO.File]::ReadAllLines($Path, [Text.Encoding]::Default)) {
        if ($line -match '^\s*\[([^\]]+)\]') { $section = $Matches[1] }
        elseif ($section -in 'System Access','Registry Values','Privilege Rights' -and $line -match '^\s*([^=]+?)\s*=\s*(.*?)\s*$') {
            if ($section -eq 'Privilege Rights') {
                $values.Rights[$Matches[1]] = @(ConvertFrom-RightAssignment $Matches[2])
            } else { $values[$Matches[1]] = $Matches[2] }
        }
    }
    # secedit omits unassigned rights, so a usable export has at least one assignment.
    if (!$AllowMissingRights -and !($values.Rights.Keys | Where-Object {
        $_ -in $script:knownRights -and $values.Rights[$_].Count
    })) {
        throw "Missing or empty [Privilege Rights] in $Path."
    }
    $values
}

function Format-InfElement {
    param([string]$Text)
    # Outside quotes, a semicolon starts a comment and an outer space or a final backslash is lost.
    if ($Text -match '[,;"]|\A\s|[\s\\]\z') { return '"' + $Text.Replace('"','""') + '"' }
    $Text
}

function ConvertTo-InfValue {
    param($Item)
    if ($Item.templateKind -eq 'MULTI_SZ' -or $Item.kind -eq 'MULTI_SZ') {
        $parts = foreach ($part in $Item.value) { Format-InfElement $part }
        return '7,' + ($parts -join ',')
    }
    if ($Item.kind -eq 'DWORD') { return "4,$($Item.value)" }
    $type = @{SZ=1; EXPAND_SZ=2}[$Item.kind]
    '{0},"{1}"' -f $type,$Item.value.Replace('"','""')
}

function Get-UnreadableSystemName {
    param($Items, $Original)
    if ('0'.Equals($Original.LockoutBadCount) -and !$Original.ContainsKey('AllowAdministratorLockout') -and
        ($Items | Where-Object { $_.section -eq 'System Access' -and $_.name -eq 'AllowAdministratorLockout' })) {
        'AllowAdministratorLockout'
    }
}

function Get-RestoredSystemName {
    param($Items, $Original)
    $skip = Get-UnreadableSystemName $Items $Original
    $names = @($Items | Where-Object { $_.section -eq 'System Access' -and $_.name -ne $skip } | ForEach-Object { $_.name })
    if ($names | Where-Object { $_ -in $script:lockoutKeys }) { $names += $script:lockoutKeys }
    $names | Select-Object -Unique
}

function Get-SecurityTemplate {
    param($Items, $Original, $Current)
    $rights = @($Items | Where-Object type -eq right)
    if ($null -ne $Original) { $system = @(Get-RestoredSystemName $Items $Original) }
    else { $system = @($Items | Where-Object section -eq 'System Access') }
    $registry = @($Items | Where-Object section -eq 'Registry Values')
    '[Unicode]'
    'Unicode=yes'
    '[Version]'
    'signature="$CHICAGO$"'
    'Revision=1'
    if ($system.Count) {
        '[System Access]'
        if ($null -ne $Original) {
            foreach ($name in $system) {
                if ($Original[$name] -notmatch '\A(?:-?[0-9]+|"[^"\r\n\x00]+")\z') { throw "Missing or invalid backup for $name" }
                "$name = $($Original[$name])"
            }
        } else {
            foreach ($item in $system) {
                if ($item.value -is [string]) { '{0} = "{1}"' -f $item.name,$item.value }
                else { "$($item.name) = $($item.value)" }
            }
        }
    }
    if ($registry.Count) {
        '[Registry Values]'
        foreach ($item in $registry) {
            $name = "MACHINE\$($item.key)\$($item.name)"
            if ($null -eq $Original) { "$name=$(ConvertTo-InfValue $item)" }
            elseif ($Original.ContainsKey($name)) { "$name=$($Original[$name])" }
        }
    }
    if ($rights.Count) {
        '[Privilege Rights]'
        foreach ($item in $rights) {
            $members = $item.value
            if ($null -ne $Original) {
                $members = @(Get-RightAssignment $Original $item.name)
            } elseif ($item.accept.include) {
                $saved = @(Get-RightAssignment $Current $item.name)
                $members = @(($saved + $members) | Sort-Object -Unique)
            }
            Format-RightAssignment $item.name $members
        }
    }
}

function ConvertTo-LgpoAction {
    param($Item)
    if ($Item.absent) { return 'DELETE' }
    if ($Item.kind -eq 'DWORD') { return "DWORD:$($Item.value)" }
    $prefix = @{SZ='SZ:'; EXPAND_SZ='EXSZ:'; MULTI_SZ='MULTISZ:'}[$Item.kind]
    ConvertTo-LgpoString $prefix ($Item.value -join "`0")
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

    ConvertTo-LgpoString $prefix $value
}

function ConvertTo-LgpoString {
    param([string]$Prefix, [string]$Value)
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
