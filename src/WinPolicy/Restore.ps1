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

function Get-RestoreFiles {
    param($Backup, $Registry, $Audit)
    if (!$Registry -and !$Audit) { return }
    $names = @('gpt.ini')
    if ($Audit) { $names += 'audit.csv' }
    if (!(Test-Path -LiteralPath "$Backup/applied.xml")) { return $names }
    if (Test-Path -LiteralPath "$Backup/restoring.xml") {
        return @((Import-Clixml -LiteralPath "$Backup/restoring.xml").Files)
    }

    $applied = Import-Clixml -LiteralPath "$Backup/applied.xml"
    foreach ($name in $names) {
        $current = Get-LocalFileState $name
        if ($current.Exists -ne $applied[$name].Exists -or $current.Hash -ne $applied[$name].Hash) {
            Write-Warning "Skipping $name because it changed after Apply."
            continue
        }
        $name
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

function Get-RestorePlan {
    param($Backup, $Exe, $Temp)
    $items = @(Read-Definition "$Backup/definition.json")
    $state = Import-Clixml -LiteralPath "$Backup/state.xml"
    $identity = Get-MachineIdentity
    if (!$state.Identity -or $state.Identity.MachineGuid -ne $identity.MachineGuid -or
        $state.Identity.ComputerName -ne $identity.ComputerName) {
        throw "Missing or mismatched machine identity in $Backup."
    }
    $changed = @($items | Where-Object { $_.id -in $state.Changed })
    if (!$changed.Count -or $changed.Count -ne $state.Changed.Count) { throw 'Invalid backup item list.' }
    $registry = @($changed | Where-Object type -eq registry)
    $security = @($changed | Where-Object type -eq security)
    $keys = @($registry | ForEach-Object { $_.key } | Sort-Object -Unique)
    $restoreAudit = $changed.type -contains 'audit'
    $files = @(Get-RestoreFiles $Backup ($keys.Count -gt 0) $restoreAudit)
    $required = @($files)
    if ($keys.Count) { $required += 'registry.pol' }
    foreach ($name in $required) {
        if ($state.Files[$name] -isnot [bool] -or
            $state.Files[$name] -ne (Test-Path -LiteralPath "$Backup/$name" -PathType Leaf)) {
            throw "Inconsistent backup: $name"
        }
    }
    $original = Get-CompleteSecurity (Read-Security "$Backup/security.inf") $security $state.Intervals
    $entries = @()
    $records = @()
    if ($keys.Count) {
        try {
            $records = @(Read-RegistryPol "$Backup/registry.pol" $keys)
            $entries = @(Get-PolicyEntry "$Backup/registry.pol" $keys $Exe)
            Confirm-PolicyConversion $entries $records $Exe $Temp
        } catch {
            throw "Cannot restore keys [$($keys -join ', ')] from backup $Backup. $_"
        }
    }
    $inf = @()
    if ($security.Count) { $inf = @(Get-SecurityTemplate $security $original) }
    $rawItems = @($changed | Where-Object {
        $_.type -eq 'registry' -or ($_.type -eq 'security' -and $_.section -eq 'Registry Values')
    })
    foreach ($item in $rawItems) {
        if ($state.Raw[$item.id].Exists -isnot [bool]) { throw "Missing raw value: $($item.id)" }
    }
    [pscustomobject]@{
        State=$state; Keys=$keys; Entries=$entries; Security=$original; SecurityItems=$security; Inf=$inf
        RestoreAudit=$restoreAudit; Audit=(Read-AuditMap "$Backup/effective.csv")
        RawItems=$rawItems; Records=$records; RestoreFiles=$files
    }
}

function Repair-RawValue {
    param($Plan)
    foreach ($item in $Plan.RawItems) {
        $saved = $Plan.State.Raw[$item.id]
        if (Test-RawEquality (Read-RawValue $item) $saved) { continue }
        if ($item.type -eq 'registry') {
            $managed = $Plan.Records | Where-Object { $_.Key -eq $item.key -and $_.Name -eq $item.name }
            if (!$managed) { Write-RawValue $item $saved }
        } elseif (!$Plan.Security.ContainsKey("MACHINE\$($item.key)\$($item.name)")) {
            Write-RawValue $item $saved
        }
    }
}

function Confirm-Restoration {
    param($Plan, $Backup, $Temp)
    $current = Export-EffectivePolicy $Temp
    $root = Get-PolicyRoot
    if ($Plan.Keys.Count) {
        $pol = Join-Path $root $script:localFiles['registry.pol']
        $records = @(Read-RegistryPol $pol $Plan.Keys)
        $diff = @(Compare-PolicyRecords $Plan.Records $records)
        if ($diff.Count) { throw "Restore verification failed for registry.pol: $($diff -join ', ')" }
    }
    foreach ($item in $Plan.RawItems) {
        if (!(Test-RawEquality (Read-RawValue $item) $Plan.State.Raw[$item.id])) {
            throw "Restore verification failed for $($item.id)"
        }
    }
    $security = Get-CompleteSecurity $current.Security $Plan.SecurityItems
    foreach ($line in $Plan.Inf) {
        if ($line -match '^([A-Za-z0-9_]+) = (-?\d+)$' -and $security[$Matches[1]] -ne $Matches[2]) {
            throw "Restore verification failed for $($Matches[1])"
        }
    }
    if ($Plan.RestoreAudit) {
        foreach ($guid in $Plan.Audit.Keys) {
            if ($current.Audit[$guid] -ne $Plan.Audit[$guid]) {
                throw "Restore verification failed for $guid (expected $($Plan.Audit[$guid]), got $($current.Audit[$guid]))."
            }
        }
    }
    foreach ($name in $Plan.RestoreFiles) {
        $file = Get-LocalFileState $name
        if ($Plan.State.Files[$name] -ne $file.Exists -or
            ($file.Exists -and $file.Hash -ne (Get-FileHash -LiteralPath "$Backup/$name").Hash)) {
            throw "Restore verification failed for $name"
        }
    }
}

function Invoke-RestorePlan {
    param($Plan, $Backup, $Exe, $Temp)
    # A retry must not mistake files changed by this attempt for third-party edits.
    if (!(Test-Path -LiteralPath "$Backup/restoring.xml")) {
        @{Files=@($Plan.RestoreFiles)} | Export-Clixml -LiteralPath "$Backup/restoring.xml"
    }
    if ($Plan.Keys.Count) {
        $clear = foreach ($key in $Plan.Keys) { "Computer`r`n$key`r`n*`r`nCLEAR" }
        $text = (@($clear) + $Plan.Entries) -join "`r`n`r`n"
        $textPath = Join-Path $Temp 'restore.txt'
        Write-UnicodePolicy $textPath $text
        Invoke-Lgpo $Exe @('/t',$textPath) | Out-Null
    }
    if ($Plan.Inf.Count -and ($Plan.Inf -match '^(?:MACHINE\\|[A-Za-z0-9_]+ = )')) {
        $infPath = Join-Path $Temp 'restore.inf'
        Write-UnicodePolicy $infPath $Plan.Inf
        Invoke-Lgpo $Exe @('/s',$infPath) | Out-Null
    }
    if ('audit.csv' -in $Plan.RestoreFiles) { Copy-OriginalFile $Backup $Plan.State 'audit.csv' }
    Invoke-Native gpupdate.exe @('/force','/target:computer','/wait:-1') | Out-Null
    if ('gpt.ini' -in $Plan.RestoreFiles) { Copy-OriginalFile $Backup $Plan.State 'gpt.ini' }
    if ($Plan.RestoreAudit) {
        $auditPath = Join-Path $Backup 'effective.csv'
        Invoke-Native auditpol.exe @('/restore',"/file:$auditPath") | Out-Null
    }
    Repair-RawValue $Plan
    Confirm-Restoration $Plan $Backup $Temp
}
