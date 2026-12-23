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
    # NUL cannot occur inside names. Hex keeps the data byte-exact under case folding.
    $counts = [Collections.Generic.Dictionary[string,int]]::new([StringComparer]::OrdinalIgnoreCase)
    $rows = $Expected
    foreach ($delta in 1,-1) {
        foreach ($row in $rows) {
            $key = ($row.Key,$row.Name,$row.Type,$row.Size,[BitConverter]::ToString($row.Data)) -join "`0"
            if (!$counts.ContainsKey($key)) { $counts[$key] = 0 }
            $counts[$key] += $delta
        }
        $rows = $Actual
    }
    foreach ($key in $counts.Keys) {
        if ($counts[$key] -eq 0) { continue }
        $fields = $key.Split([char]0)
        $difference = if ($counts[$key] -gt 0) { 'missing' } else { 'unexpected' }
        "$difference $($fields[0])\$($fields[1]) (type $($fields[2]), size $($fields[3]))"
    }
}

function Get-PolicyDword {
    param($Records,$Item)
    foreach ($row in $Records) {
        if ($row.Key.Equals($Item.key,[StringComparison]::OrdinalIgnoreCase) -and
            $row.Name.Equals($Item.name,[StringComparison]::OrdinalIgnoreCase) -and
            $row.Type -eq 4 -and $row.Size -eq 4) {
            return [BitConverter]::ToUInt32($row.Data,0)
        }
    }
}
