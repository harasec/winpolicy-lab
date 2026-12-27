[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('Test','Apply','Restore','Export','Report','Drift')][string]$Action,
    [string]$DefinitionPath,
    [string]$BackupPath,
    [string]$LgpoPath,
    [switch]$Force,
    [object[]]$Profile,
    [object[]]$Include,
    [object[]]$Exclude,
    [string]$ExceptionPath,
    [switch]$Effective,
    [string]$GpoPath,
    [string]$GpoName,
    [string]$ReportPath,
    [string]$TemplatePath,
    [string[]]$CandidatePath,
    [string]$DriftPath,
    [switch]$EventLog
)
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in parameter defaults under -File.
if (!$DefinitionPath) { $DefinitionPath = "$PSScriptRoot/policies/baseline.json" }
if (!$LgpoPath) { $LgpoPath = "$PSScriptRoot/tools/bin/LGPO.exe" }
try {
    if ($PSBoundParameters.ContainsKey('Force') -and $Action -ne 'Restore') {
        throw '-Force is only valid for Restore.'
    }
    if ($PSBoundParameters.ContainsKey('Effective') -and $Action -notin 'Test','Report') {
        throw '-Effective is only valid for Test or Report.'
    }
    foreach ($name in 'GpoPath','GpoName') {
        if ($Action -ne 'Export' -and $PSBoundParameters.ContainsKey($name)) { throw "-$name is only valid for Export." }
    }
    foreach ($name in 'ReportPath','TemplatePath','CandidatePath') {
        if ($Action -ne 'Report' -and $PSBoundParameters.ContainsKey($name)) { throw "-$name is only valid for Report." }
    }
    foreach ($name in 'DriftPath','EventLog') {
        if ($Action -ne 'Drift' -and $PSBoundParameters.ContainsKey($name)) { throw "-$name is only valid for Drift." }
    }
    foreach ($name in 'BackupPath','LgpoPath') {
        if ($Action -in 'Export','Report','Drift' -and $PSBoundParameters.ContainsKey($name)) { throw "-$name is not valid for $Action." }
    }
    $selection = @{}
    foreach ($name in 'Profile','Include','Exclude','ExceptionPath') {
        if (!$PSBoundParameters.ContainsKey($name)) { continue }
        if ($Action -eq 'Restore') { throw "-$name is not valid for Restore." }
        $values = $PSBoundParameters[$name]
        if ($name -eq 'ExceptionPath') { $selection[$name] = $values; continue }
        if (!$values.Count) { throw "Empty -$name." }
        # Splitting first would silently turn a decimal selector into a different string.
        $selection[$name] = @(foreach ($value in $values) {
            if ($value -isnot [string]) { throw "Use strings for -$name. Quote numeric identifiers." }
            foreach ($part in $value.Split(',')) {
                if (!$part.Trim()) { throw "Empty -$name element." }
                $part.Trim()
            }
        })
    }
    Import-Module "$PSScriptRoot/src/WinPolicy/WinPolicy.psd1" -Force
    if ($Action -eq 'Test') {
        $rows = @(Test-LocalPolicy -DefinitionPath $DefinitionPath @selection -Effective:$Effective)
        $rows
        if ($rows | Where-Object { $_.Status -in 'NonCompliant','NotEvaluated' }) { exit 2 }
    } else {
        $options = @{WhatIf=$WhatIfPreference}
        if ($PSBoundParameters.ContainsKey('Confirm')) { $options.Confirm = $PSBoundParameters['Confirm'] }
        if ($Action -eq 'Drift') {
            if ([string]::IsNullOrWhiteSpace($DriftPath)) { throw 'Specify -DriftPath.' }
            $rows = @(Find-PolicyDrift -DefinitionPath $DefinitionPath -Path $DriftPath -EventLog:$EventLog -WarningVariable warnings @selection @options)
            $rows
            if ($rows.Count -or $warnings -match '^Not compared') { exit 2 }
        } elseif ($Action -eq 'Report') {
            if ([string]::IsNullOrWhiteSpace($ReportPath)) { throw 'Specify -ReportPath.' }
            foreach ($name in 'TemplatePath','CandidatePath') {
                if ($PSBoundParameters.ContainsKey($name)) { $options[$name] = $PSBoundParameters[$name] }
            }
            Export-PolicyReport -DefinitionPath $DefinitionPath -ReportPath $ReportPath -Effective:$Effective @selection @options
        } elseif ($Action -eq 'Export') {
            if ([string]::IsNullOrWhiteSpace($GpoPath)) { throw 'Specify -GpoPath.' }
            if ([string]::IsNullOrWhiteSpace($GpoName)) { throw 'Specify -GpoName.' }
            Export-GpoBackup -DefinitionPath $DefinitionPath -Path $GpoPath -Name $GpoName @selection @options
        } else {
            if ([string]::IsNullOrWhiteSpace($BackupPath)) { throw 'Specify -BackupPath.' }
            $options += @{BackupPath=$BackupPath; LgpoPath=$LgpoPath}
            if ($Action -eq 'Apply') { Set-LocalPolicy -DefinitionPath $DefinitionPath @selection @options }
            else { Restore-LocalPolicy @options -Force:$Force }
        }
    }
    exit 0
} catch {
    Write-Error $_ -ErrorAction Continue
    exit 1
}
