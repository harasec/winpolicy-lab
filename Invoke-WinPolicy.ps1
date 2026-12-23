[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('Test','Apply','Restore')][string]$Action,
    [string]$DefinitionPath,
    [string]$BackupPath,
    [string]$LgpoPath,
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in parameter defaults under -File.
if (!$DefinitionPath) { $DefinitionPath = "$PSScriptRoot/policies/baseline.json" }
if (!$LgpoPath) { $LgpoPath = "$PSScriptRoot/tools/bin/LGPO.exe" }
try {
    if ($PSBoundParameters.ContainsKey('Force') -and $Action -ne 'Restore') {
        throw '-Force is only valid for Restore.'
    }
    Import-Module "$PSScriptRoot/src/WinPolicy/WinPolicy.psd1" -Force
    if ($Action -eq 'Test') {
        $rows = @(Test-LocalPolicy -DefinitionPath $DefinitionPath)
        $rows
        if ($rows | Where-Object { !$_.InDesiredState }) { exit 2 }
    } else {
        if ([string]::IsNullOrWhiteSpace($BackupPath)) { throw 'Specify -BackupPath.' }
        $options = @{BackupPath=$BackupPath; LgpoPath=$LgpoPath; WhatIf=$WhatIfPreference}
        if ($PSBoundParameters.ContainsKey('Confirm')) { $options.Confirm = $PSBoundParameters['Confirm'] }
        if ($Action -eq 'Apply') {
            Set-LocalPolicy -DefinitionPath $DefinitionPath @options
        } else {
            Restore-LocalPolicy @options -Force:$Force
        }
    }
    exit 0
} catch {
    Write-Error $_ -ErrorAction Continue
    exit 1
}
