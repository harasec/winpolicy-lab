$script:localFiles = @{
    'registry.pol' = 'Machine/registry.pol'
    'audit.csv' = 'Machine/Microsoft/Windows NT/Audit/audit.csv'
    'gpt.ini' = 'gpt.ini'
}

function New-WorkDirectory {
    $path = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
    [IO.Directory]::CreateDirectory($path).FullName
}

function Remove-WorkDirectory {
    param($Path)
    try { [IO.Directory]::Delete($Path,$true) }
    catch { Write-Warning "Cannot remove temporary directory '$Path': $_" -WarningAction Continue }
}

function Export-SecurityPolicy {
    param($Path, $Log)
    Invoke-Native secedit.exe @('/export','/cfg',$Path,'/areas','SECURITYPOLICY','USER_RIGHTS','/log',$Log,'/quiet') | Out-Null
    Read-Security $Path
}

function Export-EffectivePolicy {
    param($Path)
    $security = Export-SecurityPolicy (Join-Path $Path 'security.inf') (Join-Path $Path 'export.log')
    $audit = Join-Path $Path 'effective.csv'
    Invoke-Native auditpol.exe @('/backup',"/file:$audit") | Out-Null
    [pscustomobject]@{Security=$security; Audit=(Read-AuditMap $audit)}
}

function Format-PolicyResult {
    param($Item, $Actual, $PolicyValue, $Valid, $Reason, [switch]$NotEvaluated)
    $status = if ($null -ne $Reason) { 'Exception' }
    elseif ($NotEvaluated) { 'NotEvaluated' }
    elseif ($Valid) { 'Compliant' }
    else { 'NonCompliant' }
    [pscustomobject]@{
        Id=$Item.id; Ref=$Item.ref; Type=$Item.type; Desired=$Item.value; Actual=$Actual
        PolicyValue=$PolicyValue; InDesiredState=$Valid; Status=$status; Reason=$Reason
    }
}

function Get-PolicyResult {
    param($Items, [switch]$Effective)
    $temp = New-WorkDirectory
    try {
        $export = Export-EffectivePolicy $temp
        $keys = @($Items | Where-Object type -eq registry | ForEach-Object { $_.key })
        if (!$Effective -and $keys.Count) {
            $pol = Join-Path (Get-PolicyRoot) $script:localFiles['registry.pol']
            $records = @(Read-RegistryPol $pol $keys)
        }
        if ($Items.scope -contains 'user') {
            $hives = @(Get-UserHiveName | Where-Object { $_ -match '\AS-1-(5-21|12-1)(-[0-9]+)+\z' })
        }
        foreach ($item in $Items) {
            $notEvaluated = $false
            $policyValue = $null
            $actual = $null
            if ($item.scope -eq 'user') {
                $notEvaluated = !$hives.Count
                $result = Get-UserRegistryResult $item $hives
                $actual = $result.Actual
                $valid = $result.Valid
            } elseif ($item.key) {
                $raw = ConvertTo-RegistryObservation (Read-RawValue $item)
                $actual = $raw.Value
                $valid = Test-RegistryState $item $raw
                if ($item.type -eq 'registry' -and !$Effective) {
                    $policy = ConvertTo-RegistryObservation (Get-PolicyState $records $item)
                    $policyValue = $policy.Value
                    $valid = $valid -and (Test-RegistryState $item $policy)
                }
            } else {
                if ($item.type -eq 'audit') { $actual = $export.Audit[$item.guid] }
                elseif ($item.type -eq 'right') { $actual = @(Get-RightAssignment $export.Security $item.name) }
                else {
                    $text = $export.Security[$item.name]
                    if ($text -match '\A"([^"]*)"\z') { $actual = $Matches[1] }
                    elseif ($text -match '\A-?[0-9]+\z') { $actual = [int]$text }
                }
                $valid = Test-Acceptance $item $actual
            }
            Format-PolicyResult $item $actual $policyValue $valid -NotEvaluated:$notEvaluated
        }
    } finally { Remove-WorkDirectory $temp }
}

function Get-CompleteSecurity {
    param($Security, $Items, $Intervals)
    $values = $Security.Clone()
    if ($Items | Where-Object { $_.name -in $script:lockoutKeys }) {
        foreach ($name in 'LockoutDuration','ResetLockoutCount') {
            if (!$values.ContainsKey($name)) {
                if ($null -eq $Intervals) { $Intervals = Read-LockoutInterval }
                $values[$name] = $Intervals[$name]
            }
        }
    }
    $values
}

function Write-LockoutWarning {
    Write-Warning 'AllowAdministratorLockout cannot be read while the lockout threshold is 0. Restore will not change it back.'
}

function Assert-LockoutChange {
    param($Items, $Results)
    # A zero threshold hides this setting, so a change could be neither checked nor undone.
    $hidden = @($Items | Where-Object { $_.name -eq 'AllowAdministratorLockout' -and $_.section -eq 'System Access' -and
        $null -eq ($Results | Where-Object Id -eq $_.id).Actual })
    if (!$hidden.Count) { return }
    # The default domain policy resets the threshold to 0 on the next refresh.
    if (Test-DomainMember) {
        throw 'AllowAdministratorLockout cannot be read while the lockout threshold is 0. Exclude it on a domain member.'
    }
    $threshold = @($Items | Where-Object { $_.name -eq 'LockoutBadCount' -and $_.section -eq 'System Access' -and $_.value -gt 0 })
    if (!$threshold.Count) {
        throw 'AllowAdministratorLockout cannot be read back. Apply it together with a LockoutBadCount above 0.'
    }
    Write-LockoutWarning
}

function Save-Snapshot {
    param($Items, $Path, $Changed)
    if (Test-Path -LiteralPath $Path) { throw "Backup already exists: $Path" }
    [void][IO.Directory]::CreateDirectory($Path)
    $effective = Export-EffectivePolicy $Path
    $root = Get-PolicyRoot
    $files = @{}
    foreach ($name in $script:localFiles.Keys) {
        $source = Join-Path $root $script:localFiles[$name]
        $files[$name] = Test-Path -LiteralPath $source -PathType Leaf
        if ($files[$name]) { [IO.File]::Copy($source, (Join-Path $Path $name)) }
    }
    $raw = @{}
    foreach ($item in $Items) {
        if ($item.type -eq 'registry' -or ($item.type -eq 'security' -and $item.section -eq 'Registry Values')) {
            $raw[$item.id] = Read-RawValue $item
        }
        if ($item.type -eq 'audit' -and !$effective.Audit.ContainsKey($item.guid)) {
            throw "Missing audit GUID: $($item.guid)"
        }
    }
    $security = @($Items | Where-Object { $_.type -in 'security','right' -and $_.id -in $Changed })
    $complete = Get-CompleteSecurity $effective.Security $security
    Get-SecurityTemplate $security $complete | Out-Null
    $rights = Get-ResolvedRight $security $effective.Security
    $intervals = @{LockoutDuration=$complete.LockoutDuration; ResetLockoutCount=$complete.ResetLockoutCount}
    ConvertTo-Json -InputObject @($Items) -Depth 5 | Set-Content -LiteralPath "$Path/definition.json" -Encoding UTF8
    [pscustomobject]@{
        Identity=(Get-MachineIdentity); Files=$files; Raw=$raw; Intervals=$intervals; Rights=$rights; Changed=@($Changed)
    } | Export-Clixml -LiteralPath "$Path/state.xml" -Depth 8 -NoClobber
}

function Test-RawEquality {
    param($Left, $Right)
    if (!$Left.Exists -or !$Right.Exists) { return $Left.Exists -eq $Right.Exists }
    if ((Test-EmptyMultiString $Left) -and (Test-EmptyMultiString $Right)) { return $true }
    # -ceq ignores zero-width characters and equates composed with decomposed text.
    $Left.Kind -eq $Right.Kind -and [string]::Equals(
        (ConvertTo-Json -InputObject $Left.Value -Compress),
        (ConvertTo-Json -InputObject $Right.Value -Compress), [StringComparison]::Ordinal)
}

function Get-LocalFileState {
    param($Name)
    $path = Join-Path (Get-PolicyRoot) $script:localFiles[$Name]
    $exists = Test-Path -LiteralPath $path -PathType Leaf
    # An empty pipeline result does not survive Export-Clixml as a null.
    $hash = ''
    if ($exists) { $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash }
    @{Exists=$exists; Hash=$hash}
}

function Read-SecurityState {
    param($Items, $Names, $Temp)
    # Restore writes the lockout values back together, so $Names can exceed the names of $Items.
    $state = @{System=@{}; Rights=@{}; Raw=@{}}
    $rights = @($Items | Where-Object type -eq right)
    if ($Names.Count -or $rights.Count) {
        $export = Export-SecurityPolicy (Join-Path $Temp 'state.inf') (Join-Path $Temp 'state.log')
        $security = Get-CompleteSecurity $export $Items
        foreach ($name in $Names) { $state.System[$name] = $security[$name] }
        foreach ($item in $rights) { $state.Rights[$item.name] = @(Get-RightAssignment $security $item.name) }
    }
    foreach ($item in $Items | Where-Object { $_.key }) { $state.Raw[$item.id] = Read-RawValue $item }
    $state
}

function Save-AppliedFiles {
    param($Backup, $Keys, $Security)
    $files = @{}
    foreach ($name in 'gpt.ini','audit.csv') { $files[$name] = Get-LocalFileState $name }
    if ($Keys.Count) {
        $pol = Join-Path (Get-PolicyRoot) $script:localFiles['registry.pol']
        [IO.File]::Copy($pol,"$Backup/applied.pol")
    }
    $files.Security = $Security
    # Keep the original backup usable if recording the applied state fails.
    $files | Export-Clixml -LiteralPath "$Backup/applied.tmp" -Depth 8 -NoClobber
    [IO.File]::Move("$Backup/applied.tmp","$Backup/applied.xml")
}
