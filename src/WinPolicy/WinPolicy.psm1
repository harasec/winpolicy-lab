$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/Platform.ps1"
. "$PSScriptRoot/Compare.ps1"
. "$PSScriptRoot/Rights.ps1"
. "$PSScriptRoot/Definition.ps1"
. "$PSScriptRoot/Selection.ps1"
. "$PSScriptRoot/RegistryPol.ps1"
. "$PSScriptRoot/Formats.ps1"
. "$PSScriptRoot/Snapshot.ps1"
. "$PSScriptRoot/Restore.ps1"
. "$PSScriptRoot/GpoBackup.ps1"
. "$PSScriptRoot/Template.ps1"
. "$PSScriptRoot/Report.ps1"
. "$PSScriptRoot/Drift.ps1"

function Test-LocalPolicy {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory,Position=0)][string]$DefinitionPath,
        [ValidateNotNullOrEmpty()][object[]]$Profile,
        [object[]]$Include,
        [object[]]$Exclude,
        [ValidateNotNullOrEmpty()][string]$ExceptionPath,
        [switch]$Effective
    )
    Confirm-Environment
    $selection = Get-SelectedPolicy $DefinitionPath $PSBoundParameters -ReportExceptions -KeepUser:$Effective
    if (!$selection.Reasons.Count) { return Get-PolicyResult $selection.Items -Effective:$Effective }
    $results = @{}
    if ($selection.Items.Count) {
        foreach ($row in Get-PolicyResult $selection.Items -Effective:$Effective) { $results[$row.Id] = $row }
    }
    foreach ($item in $selection.Visible) {
        if ($selection.Reasons.ContainsKey($item.id)) {
            Format-PolicyResult -Item $item -Reason $selection.Reasons[$item.id]
        } else { $results[$item.id] }
    }
}

function Backup-LocalPolicy {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory,Position=0)][string]$DefinitionPath,
        [Parameter(Mandatory,Position=1)][string]$Path,
        [ValidateNotNullOrEmpty()][object[]]$Profile,
        [object[]]$Include,
        [object[]]$Exclude,
        [ValidateNotNullOrEmpty()][string]$ExceptionPath
    )
    $items = (Get-SelectedPolicy $DefinitionPath $PSBoundParameters).Items
    Confirm-Environment
    $destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    Save-Snapshot $items $destination $items.id
    if (Get-UnreadableSystemName $items (Read-Security "$destination/security.inf")) { Write-LockoutWarning }
    $keys = @($items | Where-Object type -eq registry | ForEach-Object { $_.key } | Sort-Object -Unique)
    if ($keys.Count) { $null = Read-PolicyBackup $destination $keys }
}

function Invoke-PolicyChange {
    param($Changes, $Backup, $Exe, $Temp, $SecurityState)
    $registry = @($Changes | Where-Object type -eq registry)
    $security = @($Changes | Where-Object { $_.type -in 'security','right' })
    $audit = @($Changes | Where-Object type -eq audit)
    $text = Join-Path $Temp 'apply.txt'
    $inf = Join-Path $Temp 'apply.inf'
    $csv = Join-Path $Temp 'apply.csv'
    if ($registry.Count) {
        $blocks = foreach ($item in $registry) {
            @('Computer',$item.key,$item.name,(ConvertTo-LgpoAction $item)) -join "`r`n"
        }
        Write-UnicodePolicy $text ($blocks -join "`r`n`r`n")
        Invoke-Lgpo $Exe @('/t',$text) | Out-Null
    }
    if ($security.Count) {
        Write-UnicodePolicy $inf @(Get-SecurityTemplate $security -Current $SecurityState)
        Invoke-Lgpo $Exe @('/s',$inf) | Out-Null
    }
    if ($audit.Count) {
        Write-AuditOverlay "$Backup/effective.csv" $audit $csv
        Invoke-Lgpo $Exe @('/ac',$csv,'/e','audit') | Out-Null
    }
}

function Set-LocalPolicy {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory,Position=0)][string]$DefinitionPath,
        [Parameter(Mandatory,Position=1)][string]$BackupPath,
        [Parameter(Mandatory,Position=2)][string]$LgpoPath,
        [ValidateNotNullOrEmpty()][object[]]$Profile,
        [object[]]$Include,
        [object[]]$Exclude,
        [ValidateNotNullOrEmpty()][string]$ExceptionPath
    )
    $items = (Get-SelectedPolicy $DefinitionPath $PSBoundParameters).Items
    Confirm-Environment
    $before = @(Get-PolicyResult $items)
    $ids = @($before | Where-Object { !$_.InDesiredState } | ForEach-Object { $_.Id })
    if (!$ids.Count) { return $before }
    Assert-RightChange @($items | Where-Object { $_.id -in $ids }) $before
    Assert-LockoutChange @($items | Where-Object { $_.id -in $ids }) $before
    if (!$PSCmdlet.ShouldProcess('Local computer', "Apply $($ids -join ', ')")) { return }
    $ConfirmPreference = 'None'
    $exe = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LgpoPath)
    Confirm-Lgpo $exe
    $backup = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BackupPath)
    Save-Snapshot $items $backup $ids
    $changes = @($items | Where-Object { $_.id -in $ids })
    $temp = New-WorkDirectory
    try {
        $plan = Get-RestorePlan $backup $exe $temp
        foreach ($id in $plan.Managed.Keys) {
            if (!(Test-RawEquality $plan.State.Raw[$id] $plan.Managed[$id])) {
                Write-Warning "$id differs from registry.pol. Restore will use the policy result."
            }
        }
        try {
            Invoke-PolicyChange $changes $backup $exe $temp $plan.Security
            Invoke-Native gpupdate.exe @('/force','/target:computer','/wait:-1') | Out-Null
            $after = @(Get-PolicyResult $items)
            $failed = @($after | Where-Object { !$_.InDesiredState } | ForEach-Object { $_.Id })
            if ($failed.Count) { throw "Apply verification failed for $($failed -join ', ')." }
            Save-AppliedFiles $backup $plan.Keys (Read-SecurityState $plan.SecurityItems $plan.SystemNames $temp)
        } catch { throw "Apply failed. Restore from $backup. $_" }
        $after
    } finally { Remove-WorkDirectory $temp }
}

function Restore-LocalPolicy {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory,Position=0)][string]$BackupPath,
        [Parameter(Mandatory,Position=1)][string]$LgpoPath,
        [switch]$Force
    )
    Confirm-Environment
    $backup = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BackupPath)
    if (!$PSCmdlet.ShouldProcess('Local computer', "Restore from $backup")) { return }
    $ConfirmPreference = 'None'
    $exe = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LgpoPath)
    Confirm-Lgpo $exe
    $temp = New-WorkDirectory
    try {
        $plan = Get-RestorePlan $backup $exe $temp -Force:$Force
        Invoke-RestorePlan $plan $backup $exe $temp
    } finally { Remove-WorkDirectory $temp }
}

function Export-GpoBackup {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory,Position=0)][string]$DefinitionPath,
        [Parameter(Mandatory,Position=1)][string]$Path,
        [Parameter(Mandatory,Position=2)][string]$Name,
        [ValidateNotNullOrEmpty()][object[]]$Profile,
        [object[]]$Include,
        [object[]]$Exclude,
        [ValidateNotNullOrEmpty()][string]$ExceptionPath
    )
    if (!$Name.Trim() -or $Name -match '[\x00-\x1f]|\]\]>') { throw 'Invalid GPO name.' }
    $items = (Get-SelectedPolicy $DefinitionPath $PSBoundParameters -KeepUser).Items
    # The target computers are unknown here, so check the assignments on their own.
    Assert-RightChange $items @($items | ForEach-Object { @{Id=$_.id; Actual=@()} })
    $root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if (!$PSCmdlet.ShouldProcess($root, "Create a GPO backup of '$Name'")) { return }
    $user = @($items | Where-Object scope -eq user)
    $computer = @($items | Where-Object { $_.scope -ne 'user' })
    $backupId = "{$([guid]::NewGuid())}".ToUpperInvariant()
    $gpoId = "{$([guid]::NewGuid())}".ToUpperInvariant()
    $folder = Join-Path $root $backupId
    Write-GpoContent "$folder/DomainSysvol/GPO" $computer $user
    [IO.File]::WriteAllText("$folder/Backup.xml", (Get-GpoDescription $Name $gpoId $computer $user))
    [IO.File]::WriteAllText("$folder/bkupInfo.xml", (Get-GpoInformation $Name $gpoId $backupId))
    [pscustomobject]@{Id=$backupId; Name=$Name; Path=$root; Count=$items.Count}
}

function Export-PolicyReport {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory,Position=0)][string]$DefinitionPath,
        [Parameter(Mandatory,Position=1)][string]$ReportPath,
        [ValidateNotNullOrEmpty()][object[]]$Profile,
        [object[]]$Include,
        [object[]]$Exclude,
        [ValidateNotNullOrEmpty()][string]$ExceptionPath,
        [switch]$Effective,
        [ValidateNotNullOrEmpty()][string]$TemplatePath = "$env:SystemRoot\PolicyDefinitions",
        [ValidateNotNullOrEmpty()][string[]]$CandidatePath
    )
    $provider = $drive = $null
    $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportPath,[ref]$provider,[ref]$drive)
    if ($provider.Name -ne 'FileSystem') { throw 'Specify a file system path for the report.' }
    if ([IO.Path]::GetExtension($path) -notin '.csv','.html') { throw 'Specify a .csv or .html report file.' }
    if (Test-Path -LiteralPath $path) { throw "Report already exists: $path" }
    if (![IO.Directory]::Exists([IO.Path]::GetDirectoryName($path))) { throw "Report folder not found for $path." }
    $options = @{}
    foreach ($key in 'Profile','Include','Exclude','ExceptionPath') {
        if ($PSBoundParameters.ContainsKey($key)) { $options[$key] = $PSBoundParameters[$key] }
    }
    $selection = Get-SelectedPolicy $DefinitionPath $options -ReportExceptions -KeepUser
    $templates = Get-ReportTemplate $selection.Visible $TemplatePath $CandidatePath
    if (!$PSCmdlet.ShouldProcess($path, 'Export policy report')) { return }
    $ConfirmPreference = 'None'
    # Test rejects an empty selection after it skips all active user policies.
    $results = @()
    $testable = $selection.Visible | Where-Object { $_.scope -ne 'user' -or $selection.Reasons.ContainsKey($_.id) }
    if ($Effective -or $testable) {
        $results = @(Test-LocalPolicy $DefinitionPath @options -Effective:$Effective)
    }
    $rows = @(Get-ReportRow $selection.Visible $results $templates -Effective:$Effective)
    $summary = Get-ReportSummary $path $rows
    Write-PolicyReport $rows $summary -Effective:$Effective
    $summary
}

function Find-PolicyDrift {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory,Position=0)][string]$DefinitionPath,
        [Parameter(Mandatory,Position=1)][string]$Path,
        [ValidateNotNullOrEmpty()][object[]]$Profile,
        [object[]]$Include,
        [object[]]$Exclude,
        [ValidateNotNullOrEmpty()][string]$ExceptionPath,
        [switch]$EventLog
    )
    try {
        Confirm-Environment
        $provider = $drive = $null
        $folder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path,[ref]$provider,[ref]$drive)
        if ($provider.Name -ne 'FileSystem' -or ![IO.Directory]::Exists($folder)) { throw "State folder not found: $Path" }
        $options = @{}
        foreach ($key in 'Profile','Include','Exclude','ExceptionPath') {
            if ($PSBoundParameters.ContainsKey($key)) { $options[$key] = $PSBoundParameters[$key] }
        }
        $selection = Get-SelectedPolicy $DefinitionPath $options
        $last = Get-DriftFile $folder
        $before = if ($last) { Read-DriftState $last.FullName } else { @{} }
        $name = Get-DriftFileName
        if ($last -and [string]::CompareOrdinal($name,$last.Name) -le 0) { throw "The clock is behind the latest state file: $($last.FullName)" }
        $file = Join-Path $folder $name
        $records = @(Get-DriftRecord $selection)
        $rows = @(Compare-DriftRecord $records $before)
        # The entry point looks for the start of this warning.
        $note = Get-DriftNote $records $before
        if ($note) { Write-Warning $note }
        if ($PSCmdlet.ShouldProcess($file, 'Save policy state')) {
            $ConfirmPreference = 'None'
            # The state comes last: if the event fails, the next run finds the same change again.
            if ($EventLog) {
                $result = if ($rows.Count -or $note) { @{Id=101; Type='Warning'} } else { @{Id=100; Type='Information'} }
                $exceptions = $selection.Visible.Count - $selection.Items.Count
                Write-DriftEvent @result -Message (Get-DriftSummary $file $records $rows $note $exceptions)
            }
            Write-DriftState $file $records
        }
        $rows
    } catch {
        $failure = $_
        if ($EventLog -and !$WhatIfPreference) {
            $message = "The policy drift check failed: $($failure.Exception.Message)"
            # A longer event than 32,766 characters would be refused, and nothing would tell about the failure.
            if ($message.Length -gt 2000) { $message = $message.Substring(0,2000) + '...' }
            try { Write-DriftEvent -Id 102 -Type Error -Message $message }
            catch { Write-Warning "Could not write an event: $($_.Exception.Message)" }
        }
        throw $failure
    }
}

Export-ModuleMember -Function Test-LocalPolicy, Backup-LocalPolicy, Set-LocalPolicy, Restore-LocalPolicy, Export-GpoBackup, Export-PolicyReport, Find-PolicyDrift
