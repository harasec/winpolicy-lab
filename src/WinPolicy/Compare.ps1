$script:registryKinds = @{DWORD='DWord'; SZ='String'; EXPAND_SZ='ExpandString'; MULTI_SZ='MultiString'}

function Test-PolicyEquality {
    param($Actual, $Expected)
    if ($null -eq $Expected) { return $null -eq $Actual }
    if ($Expected -is [array]) {
        if ($Actual -isnot [array]) { return $false }
        $set = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $set.UnionWith([string[]]$Actual)
        return $set.SetEquals([string[]]$Expected)
    }
    if ($Expected -is [string]) {
        return $Actual -is [string] -and $Actual.Equals($Expected,[StringComparison]::Ordinal)
    }
    $Actual -isnot [array] -and $Actual -isnot [string] -and $Actual -eq $Expected
}

function Test-Acceptance {
    param($Item, $Actual)
    if ($null -eq $Actual) { return $false }
    if ((Test-Integer $Item.value) -and !(Test-Integer $Actual)) { return $false }
    $rule = $Item.accept
    if ($null -eq $rule) { return Test-PolicyEquality $Actual $Item.value }
    if ($rule.include) {
        if ($Item.type -eq 'audit') { return ($Actual -band $Item.value) -eq $Item.value }
        foreach ($sid in $Item.value) {
            if ($sid -notin $Actual) { return $false }
        }
        return $true
    }
    if ($null -ne $rule.oneOf) {
        foreach ($candidate in $rule.oneOf) {
            if (Test-PolicyEquality $Actual $candidate) { return $true }
        }
        return $false
    }
    if ($null -ne $rule.not) {
        if ($Actual -isnot [string]) { return $false }
        foreach ($excluded in $rule.not) {
            if ($Actual.Equals($excluded,[StringComparison]::OrdinalIgnoreCase)) { return $false }
        }
        return $true
    }
    # secedit exports "never" as -1, which would satisfy any upper bound.
    if ($Actual -lt 0) { return $false }
    ($null -eq $rule.min -or $Actual -ge $rule.min) -and ($null -eq $rule.max -or $Actual -le $rule.max)
}

function Test-EmptyMultiString {
    param($Raw)
    $Raw.Kind -eq 'MultiString' -and ($Raw.Value.Count -eq 0 -or
        ($Raw.Value.Count -eq 1 -and $Raw.Value[0].Length -eq 0))
}

function ConvertTo-RegistryObservation {
    param($Raw)
    # Preserve the original signed Int32 and list representation for backup and repair.
    if ($Raw.Kind -eq 'DWord' -and $Raw.Value -lt 0) {
        return @{Exists=$Raw.Exists; Kind=$Raw.Kind; Value=([long]$Raw.Value + 4294967296L)}
    }
    if (Test-EmptyMultiString $Raw) {
        return @{Exists=$Raw.Exists; Kind=$Raw.Kind; Value=@()}
    }
    # Security templates store LegalNoticeText with an extra terminator, even when it is blank.
    if ($Raw.Kind -in 'String','ExpandString' -and $Raw.Value -is [string]) {
        return @{Exists=$Raw.Exists; Kind=$Raw.Kind; Value=$Raw.Value.TrimEnd([char]0)}
    }
    $Raw
}

function Test-RegistryState {
    param($Item, $Raw)
    if ($Item.absent) { return !$Raw.Exists }
    $Raw.Exists -and $Raw.Kind -eq $script:registryKinds[$Item.kind] -and (Test-Acceptance $Item $Raw.Value)
}

function Get-UserRegistryResult {
    param($Item, $Hives)
    $valid = $Hives.Count -gt 0
    if (!$valid) { Write-Warning "Cannot evaluate $($Item.id): no loaded user hives." }
    $distinct = [Collections.Generic.List[object]]::new()
    foreach ($sid in $Hives) {
        $raw = ConvertTo-RegistryObservation (Read-RawValue $Item -UserSid $sid)
        if (!(Test-RegistryState $Item $raw)) { $valid = $false }
        # Keep array-valued registry entries intact, including empty lists.
        $duplicate = $false
        foreach ($previous in $distinct) {
            if (Test-PolicyEquality $raw.Value $previous) { $duplicate = $true; break }
        }
        if (!$duplicate) { $distinct.Add($raw.Value) }
    }
    @{Actual=$distinct.ToArray(); Valid=$valid}
}
