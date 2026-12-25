function Test-PolicyKey {
    param([string]$PathKey, $Keys)
    foreach ($key in $Keys) {
        if ($PathKey.Equals($key,[StringComparison]::OrdinalIgnoreCase) -or
            $PathKey.StartsWith("$key\",[StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Read-PolString {
    param($Reader, $Bytes)
    $start = $Reader.BaseStream.Position
    while ($Reader.ReadUInt16() -ne 0) {}
    $length = $Reader.BaseStream.Position - $start - 2
    if ($Reader.ReadUInt16() -ne 59) { throw 'Expected semicolon after string.' }
    [Text.UnicodeEncoding]::new($false,$false,$true).GetString($Bytes,$start,$length)
}

function Format-PolicyRecordName {
    param([string]$Key, [string]$Name)
    if (!$Name.Length) { $Name = '(Default)' }
    "$Key\$Name".Replace("`r",'\r').Replace("`n",'\n')
}

function Read-RegistryPol {
    param([string]$Path, [string[]]$Keys)
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $bytes = [IO.File]::ReadAllBytes($Path)
    $reader = [IO.BinaryReader]::new([IO.MemoryStream]::new($bytes))
    try {
        if ($reader.ReadUInt32() -ne 0x67655250 -or $reader.ReadUInt32() -ne 1) {
            throw 'Expected PReg version 1.'
        }
        while ($reader.BaseStream.Position -lt $bytes.Length) {
            if ($reader.ReadUInt16() -ne 91) { throw 'Expected opening bracket.' }
            $key = Read-PolString $reader $bytes
            if (!$key.Length) { throw 'Empty key.' }
            $name = Read-PolString $reader $bytes
            $type = $reader.ReadUInt32()
            if ($reader.ReadUInt16() -ne 59) { throw 'Expected semicolon after type.' }
            $size = $reader.ReadUInt32()
            if ($reader.ReadUInt16() -ne 59) { throw 'Expected semicolon after size.' }
            if ($size -gt ($bytes.Length - $reader.BaseStream.Position - 2)) {
                throw "Invalid data size for '$(Format-PolicyRecordName $key $name)'."
            }
            $data = $reader.ReadBytes($size)
            if ($reader.ReadUInt16() -ne 93) {
                throw "Expected closing bracket for '$(Format-PolicyRecordName $key $name)'."
            }
            # A record without a name, type or data only creates its key. LGPO adds them above a cleared key.
            if (!$name -and !$type -and !$size) { continue }
            if ($null -eq $Keys -or (Test-PolicyKey $key $Keys)) {
                [pscustomobject]@{Key=$key; Name=$name; Type=$type; Size=$size; Data=$data}
            }
        }
    } catch {
        throw "Invalid registry.pol '$Path' at byte $($reader.BaseStream.Position): $_"
    } finally { $reader.Dispose() }
}

function Compare-PolicyRecords {
    param($Expected, $Actual)
    # A directive makes the relative order of every record in its key significant.
    $orderedKeys = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($row in @($Expected) + @($Actual)) {
        if ($row.Name.StartsWith('**')) { [void]$orderedKeys.Add($row.Key) }
    }
    # NUL cannot occur inside names. Hex keeps the data byte-exact under case folding.
    $counts = [Collections.Generic.Dictionary[string,int]]::new([StringComparer]::OrdinalIgnoreCase)
    $rows = $Expected
    foreach ($delta in 1,-1) {
        $positions = [Collections.Generic.Dictionary[string,int]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($row in $rows) {
            $key = ($row.Key,$row.Name) -join "`0"
            if ($row.Name -notmatch '\A\*\*(del\..+|delvals\.)\z') {
                $key += "`0" + (($row.Type,$row.Size,[BitConverter]::ToString($row.Data)) -join "`0")
            }
            if ($orderedKeys.Contains($row.Key)) {
                if (!$positions.ContainsKey($row.Key)) { $positions[$row.Key] = 0 }
                $positions[$row.Key]++
                $key += "`0#$($positions[$row.Key])"
            }
            if (!$counts.ContainsKey($key)) { $counts[$key] = 0 }
            $counts[$key] += $delta
        }
        $rows = $Actual
    }
    foreach ($key in $counts.Keys) {
        if ($counts[$key] -eq 0) { continue }
        $fields = $key.Split([char]0)
        $difference = if ($counts[$key] -gt 0) { 'missing' } else { 'unexpected' }
        $detail = if ($fields.Count -ge 5) { " (type $($fields[2]), size $($fields[3]))" }
        if ($fields[-1].StartsWith('#')) { $detail += " $($fields[-1])" }
        "$difference $($fields[0])\$($fields[1])$detail"
    }
}

function Get-PolicyRecord {
    param($Records,$Item)
    $last = $null
    foreach ($row in $Records) {
        if (!$row.Key.Equals($Item.key,[StringComparison]::OrdinalIgnoreCase)) { continue }
        if ($row.Name.Equals($Item.name,[StringComparison]::OrdinalIgnoreCase) -or
            $row.Name.Equals("**del.$($Item.name)",[StringComparison]::OrdinalIgnoreCase) -or
            $row.Name.Equals('**delvals.',[StringComparison]::OrdinalIgnoreCase)) { $last = $row }
    }
    $last
}

function Get-PolicyState {
    param($Records, $Item)
    $record = Get-PolicyRecord $Records $Item
    if (!$record -or $record.Name.StartsWith('**')) { return @{Exists=$false} }
    if ($record.Type -notin 1,2,4,7) { return @{Exists=$true} }
    # Do not let malformed data compare equal after decoding.
    try { $null = ConvertTo-LgpoValue $record }
    catch { throw "Invalid registry.pol record for $($Item.id) in $($Item.key): $_" }
    Get-PolicyRawValue $record
}

function Get-PolicyRawValue {
    param($Record)
    if ($Record.Name.StartsWith('**')) { return @{Exists=$false} }
    # ConvertTo-LgpoEntry has validated the data. Match RegistryKey.GetValue types.
    $data = $Record.Data
    switch ($Record.Type) {
        1 { $value = [Text.Encoding]::Unicode.GetString($data,0,$data.Length-2) }
        2 { $value = [Text.Encoding]::Unicode.GetString($data,0,$data.Length-2) }
        3 { $value = $data }
        4 { $value = [BitConverter]::ToInt32($data,0) }
        7 {
            $text = [Text.Encoding]::Unicode.GetString($data,0,$data.Length-4)
            $value = $text.Split([char]0,[StringSplitOptions]::RemoveEmptyEntries)
        }
        11 { $value = [BitConverter]::ToInt64($data,0) }
        default { throw "Unsupported registry type $($Record.Type)." }
    }
    @{Exists=$true; Kind=([Microsoft.Win32.RegistryValueKind][int]$Record.Type).ToString(); Value=$value}
}
