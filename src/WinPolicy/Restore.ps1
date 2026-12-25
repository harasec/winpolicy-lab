function Copy-OriginalFile {
    param($Backup, $State, $Name)
    $destination = Join-Path (Get-PolicyRoot) $script:localFiles[$Name]
    if ($State.Files[$Name]) {
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination))
        [IO.File]::Copy((Join-Path $Backup $Name),$destination,$true)
    } elseif ([IO.File]::Exists($destination)) {
        [IO.File]::Delete($destination)
    }
}

function Test-OriginalFile {
    param($Backup, $State, $Name, $Current)
    if ($State.Files[$Name] -ne $Current.Exists) { return $false }
    !$Current.Exists -or $Current.Hash -eq (Get-FileHash -LiteralPath "$Backup/$Name" -ErrorAction Stop).Hash
}

function Get-SkippedFiles {
    param($Backup, $State, $Names, $Applied, $Pending)
    if (!$Names.Count) { return }
    if ($Pending) {
        # Older markers listed only the included files.
        foreach ($name in $Names) {
            if ($name -in $Pending.Skipped -or $name -notin $Pending.Files) { $name }
        }
        return
    }
    if (!$Applied) { return }
    foreach ($name in $Names) {
        $current = Get-LocalFileState $name
        if ($current.Exists -eq $Applied[$name].Exists -and $current.Hash -eq $Applied[$name].Hash) { continue }
        if (!(Test-OriginalFile $Backup $State $name $current)) { $name }
    }
}

function Read-PolicyValue {
    param($Path, $Keys)
    # Clearing a key makes LGPO record its parent keys, which hold no value.
    Read-RegistryPol $Path $Keys | Where-Object { $_.Name -or $_.Type -or $_.Size }
}

function Get-PolicyConflict {
    param($Backup, $Keys)
    if (!$Keys.Count -or !(Test-Path -LiteralPath "$Backup/applied.pol" -PathType Leaf)) { return }
    $current = @(Read-PolicyValue (Join-Path (Get-PolicyRoot) $script:localFiles['registry.pol']) $Keys)
    $diff = @(Compare-PolicyRecords @(Read-PolicyValue "$Backup/applied.pol" $Keys) $current)
    if (!$diff.Count -or !(Compare-PolicyRecords @(Read-PolicyValue "$Backup/registry.pol" $Keys) $current)) { return }
    $shown = @($diff | Select-Object -First 3)
    if ($diff.Count -gt 3) { $shown += "and $($diff.Count - 3) more" }
    "registry.pol: $($shown -join ', ')"
}

function Get-SecurityConflict {
    param($Current, $Applied, $Original, $Raw)
    foreach ($name in $Current.System.Keys) {
        $value = $Current.System[$name]
        if (![string]::Equals($value,$Applied.System[$name],[StringComparison]::Ordinal) -and
            ![string]::Equals($value,$Original[$name],[StringComparison]::Ordinal)) { $name }
    }
    foreach ($name in $Current.Rights.Keys) {
        $members = $Current.Rights[$name]
        if (!(Test-PolicyEquality $members @($Applied.Rights[$name])) -and
            !(Test-PolicyEquality $members @(Get-RightAssignment $Original $name))) { $name }
    }
    # An item id can hide a property of the table.
    foreach ($id in $Current.Raw.PSBase.Keys) {
        if (!(Test-RawEquality $Current.Raw[$id] $Applied.Raw[$id]) -and
            !(Test-RawEquality $Current.Raw[$id] $Raw[$id])) { $id }
    }
}

function Confirm-PolicyConversion {
    param($Entries, $Records, $Exe, $Temp)
    $converted = @()
    if ($Entries.Count) {
        $text = Join-Path $Temp 'check.txt'
        $pol = Join-Path $Temp 'check.pol'
        Write-UnicodePolicy $text ($Entries -join "`r`n`r`n")
        Invoke-Lgpo $Exe @('/r',$text,'/w',$pol) | Out-Null
        if (![IO.File]::Exists($pol)) { throw 'LGPO did not create check.pol.' }
        $converted = @(Read-RegistryPol $pol)
    }
    $diff = @(Compare-PolicyRecords $Records $converted)
    if ($diff.Count) { throw "LGPO text does not reproduce registry.pol: $($diff -join ', ')" }
}

function Read-PolicyBackup {
    param($Backup, $Keys, $Exe, $Temp)
    try {
        $records = @(Read-RegistryPol "$Backup/registry.pol" $Keys)
        $entries = @(ConvertTo-LgpoEntry $records)
        if ($Exe) { Confirm-PolicyConversion $entries $records $Exe $Temp }
        @{Records=$records; Entries=$entries}
    } catch {
        throw "Cannot restore keys [$($Keys -join ', ')] from backup $Backup. $_"
    }
}

function Get-RestorePlan {
    param($Backup, $Exe, $Temp, [switch]$Force)
    $items = @(Read-Definition "$Backup/definition.json" -Saved)
    if ($items.scope -contains 'user') { throw 'Cannot restore user policies.' }
    $state = Import-Clixml -LiteralPath "$Backup/state.xml"
    $identity = Get-MachineIdentity
    if (!$state.Identity -or $state.Identity.MachineGuid -ne $identity.MachineGuid -or
        $state.Identity.ComputerName -ne $identity.ComputerName) {
        throw "Missing or mismatched machine identity in $Backup."
    }
    $changed = @($items | Where-Object { $_.id -in $state.Changed })
    if (!$changed.Count -or $changed.Count -ne $state.Changed.Count) { throw 'Invalid backup item list.' }
    $registry = @($changed | Where-Object type -eq registry)
    $security = @($changed | Where-Object { $_.type -in 'security','right' })
    $keys = @($registry | ForEach-Object { $_.key } | Sort-Object -Unique)
    $restoreAudit = $changed.type -contains 'audit'
    $names = @()
    if ($keys.Count -or $restoreAudit) { $names += 'gpt.ini' }
    if ($restoreAudit) { $names += 'audit.csv' }
    $required = @($names)
    if ($keys.Count) { $required += 'registry.pol' }
    foreach ($name in $required) {
        if ($state.Files[$name] -isnot [bool] -or
            $state.Files[$name] -ne (Test-Path -LiteralPath "$Backup/$name" -PathType Leaf)) {
            throw "Inconsistent backup: $name"
        }
    }
    # Resolve conflicts before even the LGPO conversion check.
    $pending = $null
    $applied = $null
    if (!$Force) {
        if (Test-Path -LiteralPath "$Backup/restoring.xml") { $pending = Import-Clixml -LiteralPath "$Backup/restoring.xml" }
        elseif (Test-Path -LiteralPath "$Backup/applied.xml") { $applied = Import-Clixml -LiteralPath "$Backup/applied.xml" }
    }
    $skipped = @(Get-SkippedFiles $Backup $state $names $applied $pending)
    if ('audit.csv' -in $skipped) {
        $path = Join-Path (Get-PolicyRoot) $script:localFiles['audit.csv']
        throw "'$path' changed after Apply. Use -Force to overwrite it with the original from backup '$Backup' (remove if originally absent)."
    }
    foreach ($name in $skipped) { Write-Warning "Skipping $name because it changed after Apply." }
    $files = @($names | Where-Object { $_ -notin $skipped })
    # Older backups predate USER_RIGHTS and cannot contain right items.
    $savedSecurity = Read-Security "$Backup/security.inf" -AllowMissingRights:($items.type -notcontains 'right')
    $original = Get-CompleteSecurity $savedSecurity $security $state.Intervals
    $original.Rights = Import-SavedRight $security $state.Rights
    $systemNames = @(Get-RestoredSystemName $security $original)
    if ($applied) {
        $conflicts = @(Get-PolicyConflict $Backup $keys)
        if ($applied.Security -and $security.Count) {
            $current = Read-SecurityState $security $systemNames $Temp
            $conflicts += @(Get-SecurityConflict $current $applied.Security $original $state.Raw)
        }
        if ($conflicts.Count) {
            throw "$($conflicts -join ', ') changed after Apply (backup '$Backup'). Restore later backups first. " +
                'If there are none, something else made the change. Use -Force to discard it.'
        }
    }
    $policy = @{Entries=@(); Records=@()}
    if ($keys.Count) { $policy = Read-PolicyBackup $Backup $keys $Exe $Temp }
    $inf = @()
    if ($security.Count) { $inf = @(Get-SecurityTemplate $security $original) }
    $rawItems = @($changed | Where-Object {
        $_.type -eq 'registry' -or ($_.type -eq 'security' -and $_.section -eq 'Registry Values')
    })
    $managed = @{}
    foreach ($item in $rawItems) {
        if ($state.Raw[$item.id].Exists -isnot [bool]) { throw "Missing raw value: $($item.id)" }
        if ($item.type -eq 'registry') {
            $record = Get-PolicyRecord $policy.Records $item
            if ($record) { $managed[$item.id] = Get-PolicyRawValue $record }
        }
    }
    [pscustomobject]@{
        State=$state; Keys=$keys; Entries=$policy.Entries; Security=$original; SecurityItems=$security; Inf=$inf
        SystemNames=$systemNames
        RestoreAudit=$restoreAudit; Audit=(Read-AuditMap "$Backup/effective.csv")
        RawItems=$rawItems; Managed=$managed; Records=$policy.Records; RestoreFiles=$files; Skipped=$skipped
        Force=$Force
    }
}

function Repair-RawValue {
    param($Plan)
    foreach ($item in $Plan.RawItems) {
        if ($Plan.Managed.ContainsKey($item.id)) { continue }
        # A template can store a value differently from the original, such as with an extra terminator.
        $saved = $Plan.State.Raw[$item.id]
        if (!(Test-RawEquality (Read-RawValue $item) $saved)) { Write-RawValue $item $saved }
    }
}

function Confirm-Restoration {
    param($Plan, $Backup, $Temp)
    $differences = @()
    $current = Export-EffectivePolicy $Temp
    $root = Get-PolicyRoot
    if ($Plan.Keys.Count) {
        $pol = Join-Path $root $script:localFiles['registry.pol']
        $records = @(Read-RegistryPol $pol $Plan.Keys)
        $diff = @(Compare-PolicyRecords $Plan.Records $records)
        if ($diff.Count) { $differences += "registry.pol: $($diff -join ', ')" }
    }
    foreach ($item in $Plan.RawItems) {
        $expected = $Plan.State.Raw[$item.id]
        if ($Plan.Managed.ContainsKey($item.id)) { $expected = $Plan.Managed[$item.id] }
        if (!(Test-RawEquality (Read-RawValue $item) $expected)) { $differences += $item.id }
    }
    $security = Get-CompleteSecurity $current.Security $Plan.SecurityItems
    foreach ($name in $Plan.SystemNames) {
        if (![string]::Equals($security[$name],$Plan.Security[$name],[StringComparison]::Ordinal)) { $differences += $name }
    }
    foreach ($item in $Plan.SecurityItems | Where-Object type -eq right) {
        $expected = @(Get-RightAssignment $Plan.Security $item.name)
        $actual = @(Get-RightAssignment $security $item.name)
        if (!(Test-PolicyEquality $actual $expected)) { $differences += $item.name }
    }
    if ($Plan.RestoreAudit) {
        foreach ($guid in $Plan.Audit.Keys) {
            if ($current.Audit[$guid] -ne $Plan.Audit[$guid]) {
                $differences += "$guid (expected $($Plan.Audit[$guid]), got $($current.Audit[$guid]))"
            }
        }
    }
    foreach ($name in $Plan.RestoreFiles) {
        $file = Get-LocalFileState $name
        if (!(Test-OriginalFile $Backup $Plan.State $name $file)) { $differences += $name }
    }
    if ($differences.Count) { throw "Restore verification failed for $($differences -join ', ')." }
}

function Invoke-RestorePlan {
    param($Plan, $Backup, $Exe, $Temp)
    if (Get-UnreadableSystemName $Plan.SecurityItems $Plan.Security) {
        Write-Warning 'AllowAdministratorLockout was not restored because it could not be read at backup time.'
    }
    # A retry must not mistake files changed by this attempt for third-party edits.
    $marker = Join-Path $Backup 'restoring.xml'
    $retry = [IO.File]::Exists($marker)
    if (!$retry -or $Plan.Force) {
        $pending = Join-Path $Backup "restoring-$([guid]::NewGuid()).tmp"
        @{Files=$Plan.RestoreFiles; Skipped=$Plan.Skipped} | Export-Clixml -LiteralPath $pending -Depth 4 -NoClobber
        if ($retry) { [IO.File]::Replace($pending,$marker,[NullString]::Value) }
        else { [IO.File]::Move($pending,$marker) }
    }
    if ($Plan.Keys.Count) {
        $clear = foreach ($key in $Plan.Keys) { "Computer`r`n$key`r`n*`r`nCLEAR" }
        $text = (@($clear) + $Plan.Entries) -join "`r`n`r`n"
        $textPath = Join-Path $Temp 'restore.txt'
        Write-UnicodePolicy $textPath $text
        Invoke-Lgpo $Exe @('/t',$textPath) | Out-Null
    }
    if ($Plan.Inf.Count -and ($Plan.Inf -match '^(?:MACHINE\\|[^=]+ =)')) {
        $infPath = Join-Path $Temp 'restore.inf'
        Write-UnicodePolicy $infPath $Plan.Inf
        Invoke-Lgpo $Exe @('/s',$infPath) | Out-Null
    }
    if ('audit.csv' -in $Plan.RestoreFiles) { Copy-OriginalFile $Backup $Plan.State 'audit.csv' }
    Invoke-Native gpupdate.exe @('/force','/target:computer','/wait:-1') | Out-Null
    if ('gpt.ini' -in $Plan.RestoreFiles) {
        Copy-OriginalFile $Backup $Plan.State 'gpt.ini'
        # Once gpt.ini no longer lists the audit extension, the next refresh turns
        # every audit subcategory off. Let that happen before auditpol /restore.
        Invoke-Native gpupdate.exe @('/force','/target:computer','/wait:-1') | Out-Null
    }
    if ($Plan.RestoreAudit) {
        $auditPath = Join-Path $Backup 'effective.csv'
        Invoke-Native auditpol.exe @('/restore',"/file:$auditPath") | Out-Null
    }
    Repair-RawValue $Plan
    # secedit ignores both intervals when disabling lockout.
    if ($Plan.SystemNames -contains 'LockoutBadCount' -and '0'.Equals($Plan.Security.LockoutBadCount)) {
        $current = Read-LockoutInterval
        if ($current.LockoutDuration -ne $Plan.Security.LockoutDuration -or
            $current.ResetLockoutCount -ne $Plan.Security.ResetLockoutCount) {
            Write-LockoutInterval $Plan.Security.LockoutDuration $Plan.Security.ResetLockoutCount
        }
    }
    Confirm-Restoration $Plan $Backup $Temp
    [IO.File]::Delete($marker)
}
