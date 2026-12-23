[CmdletBinding()]
param([ValidateSet('Unit','Integration')][string]$Suite = 'Unit')
$ErrorActionPreference = 'Stop'
try {
    Import-Module Pester -MinimumVersion 5.0.0 -MaximumVersion 5.99.99 -Force
    $root = Split-Path $PSScriptRoot
    $out = Join-Path $root 'out'
    [void][IO.Directory]::CreateDirectory($out)
    $config = New-PesterConfiguration
    $config.Run.Path = Join-Path $PSScriptRoot $Suite
    $config.Run.PassThru = $true
    $config.Output.Verbosity = 'Detailed'
    $config.TestResult.Enabled = $true
    $config.TestResult.OutputPath = Join-Path $out "$Suite.xml"
    if ($Suite -eq 'Unit') {
        $config.CodeCoverage.Enabled = $true
        $config.CodeCoverage.Path = Join-Path $root 'src/WinPolicy'
        $config.CodeCoverage.OutputPath = Join-Path $out 'coverage.xml'
        $config.CodeCoverage.CoveragePercentTarget = 80
    }
    $result = Invoke-Pester -Configuration $config
    if ($result.Result -ne 'Passed' -or $result.TotalCount -eq 0) { exit 1 }
    if ($Suite -eq 'Unit' -and $result.CodeCoverage.CoveragePercent -lt 80) {
        throw "Coverage below 80% ($($result.CodeCoverage.CoveragePercent)%)"
    }
    exit 0
} catch {
    Write-Error $_ -ErrorAction Continue
    exit 1
}
