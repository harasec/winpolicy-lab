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

function Export-EffectivePolicy {
    param($Path)
    $security = Join-Path $Path 'security.inf'
    $audit = Join-Path $Path 'effective.csv'
    $log = Join-Path $Path 'export.log'
    Invoke-Native secedit.exe @('/export','/cfg',$security,'/areas','SECURITYPOLICY','/log',$log,'/quiet') | Out-Null
    Invoke-Native auditpol.exe @('/backup',"/file:$audit") | Out-Null
    [pscustomobject]@{Security=(Read-Security $security); Audit=(Read-AuditMap $audit)}
}

function Get-PolicyResult {
    param($Items)
    $temp = New-WorkDirectory
    try {
        $effective = Export-EffectivePolicy $temp
        $keys = @($Items | Where-Object type -eq registry | ForEach-Object { $_.key })
        if ($keys.Count) {
            $pol = Join-Path (Get-PolicyRoot) $script:localFiles['registry.pol']
            $records = @(Read-RegistryPol $pol $keys)
        }
        foreach ($item in $Items) {
            $policyValue = $null
            $valid = $true
            $actual = $null
            if ($item.type -eq 'audit') {
                $actual = $effective.Audit[$item.guid]
            } elseif ($item.type -eq 'security' -and $item.section -eq 'System Access') {
                if ($effective.Security.ContainsKey($item.name)) { $actual = [int]$effective.Security[$item.name] }
            } else {
                $raw = Read-RawValue $item
                $valid = $raw.Exists -and $raw.Kind -eq 'DWord'
                $actual = $raw.Value
                if ($item.type -eq 'registry') {
                    $policyValue = Get-PolicyDword $records $item
                    $valid = $valid -and $null -ne $policyValue -and $policyValue -eq $item.value
                }
            }
            [pscustomobject]@{
                Id=$item.id; Type=$item.type; Desired=$item.value; Actual=$actual; PolicyValue=$policyValue
                InDesiredState=($valid -and $null -ne $actual -and $actual -eq $item.value)
            }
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
    $security = @($Items | Where-Object { $_.type -eq 'security' -and $_.id -in $Changed })
    $complete = Get-CompleteSecurity $effective.Security $security
    Get-SecurityTemplate $security $complete | Out-Null
    $intervals = @{LockoutDuration=$complete.LockoutDuration; ResetLockoutCount=$complete.ResetLockoutCount}
    ConvertTo-Json -InputObject @($Items) -Depth 5 | Set-Content -LiteralPath "$Path/definition.json" -Encoding UTF8
    [pscustomobject]@{Identity=(Get-MachineIdentity); Files=$files; Raw=$raw; Intervals=$intervals; Changed=@($Changed)} |
        Export-Clixml -LiteralPath "$Path/state.xml" -Depth 8 -NoClobber
}

function Test-RawEquality {
    param($Left, $Right)
    if (!$Left.Exists -or !$Right.Exists) { return $Left.Exists -eq $Right.Exists }
    $Left.Kind -eq $Right.Kind -and
        (ConvertTo-Json -InputObject $Left.Value -Compress) -ceq (ConvertTo-Json -InputObject $Right.Value -Compress)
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

function Save-AppliedFiles {
    param($Backup)
    $files = @{}
    foreach ($name in 'gpt.ini','audit.csv') { $files[$name] = Get-LocalFileState $name }
    # Keep the original backup usable if recording the applied state fails.
    $files | Export-Clixml -LiteralPath "$Backup/applied.tmp" -Depth 4 -NoClobber
    [IO.File]::Move("$Backup/applied.tmp","$Backup/applied.xml")
}
