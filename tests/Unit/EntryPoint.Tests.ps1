Describe 'Invoke-WinPolicy' {
    BeforeAll {
        $entry = Join-Path $TestDrive 'Invoke-WinPolicy.ps1'
        Copy-Item "$PSScriptRoot/../../Invoke-WinPolicy.ps1" $entry
        $folder = Join-Path $TestDrive 'src/WinPolicy'
        [void][IO.Directory]::CreateDirectory($folder)
        Set-Content "$folder/WinPolicy.psd1" "@{RootModule='Stub.psm1';ModuleVersion='1.0'}"
        Set-Content "$folder/Stub.psm1" @'
function Test-LocalPolicy($DefinitionPath,$Profile,[switch]$Effective) {
    if ($DefinitionPath -eq 'profiles') {
        return [pscustomobject]@{InDesiredState=($Effective -and ($Profile -join '/') -eq 'A/B')}
    }
    if ($DefinitionPath -eq 'error') { throw 'test error' }
    [pscustomobject]@{InDesiredState=($DefinitionPath -eq 'match')}
}
function Set-LocalPolicy {
    [CmdletBinding(SupportsShouldProcess)]
    param($DefinitionPath,$BackupPath,$LgpoPath,$Profile)
    if ($BackupPath -eq 'record') { Set-Content "$PSScriptRoot/received.txt" $DefinitionPath,$LgpoPath }
    $PSBoundParameters
}
function Restore-LocalPolicy {
    [CmdletBinding(SupportsShouldProcess)]
    param($BackupPath,$LgpoPath,[switch]$Force)
    $PSBoundParameters
}
'@
    }
    AfterAll {
        # A second module named WinPolicy would break the other test files.
        Get-Module WinPolicy | Where-Object RootModule -like '*Stub.psm1' | Remove-Module -Force
    }
    It 'returns 0 for a match, 2 for drift and 1 on failure' {
        & $entry -Action Test -DefinitionPath match | Out-Null
        $LASTEXITCODE | Should -Be 0
        & $entry -Action Test -DefinitionPath drift | Out-Null
        $LASTEXITCODE | Should -Be 2
        & $entry -Action Test -DefinitionPath error 2>$null
        $LASTEXITCODE | Should -Be 1
        & $entry -Action Apply 2>$null
        $LASTEXITCODE | Should -Be 1
    }
    It 'finds the default files when started with -File' {
        foreach ($name in 'policies/baseline.json','tools/bin/LGPO.exe') {
            [void](New-Item -ItemType File -Path (Join-Path $TestDrive $name) -Force)
        }
        $program = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        & $program -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $entry -Action Apply -BackupPath record | Out-Null
        $LASTEXITCODE | Should -Be 0
        $received = @(Get-Content "$folder/received.txt")
        $received.Count | Should -Be 2
        foreach ($path in $received) { Test-Path -LiteralPath $path -PathType Leaf | Should -BeTrue }
    }
    It 'splits profiles under File and forwards Effective only for Test' {
        $program = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        & $program -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $entry -Action Test `
            -DefinitionPath profiles -Profile 'A,B' -Effective | Out-Null
        $LASTEXITCODE | Should -Be 0
        $options = & $entry -Action Apply -BackupPath save -Profile 'A,B','C'
        $options.Profile -join '/' | Should -Be 'A/B/C'
        foreach ($action in 'Apply','Restore') {
            & $entry -Action $action -BackupPath save -Effective 2>$null
            $LASTEXITCODE | Should -Be 1
        }
        & $entry -Action Restore -BackupPath save -Profile A 2>$null
        $LASTEXITCODE | Should -Be 1
    }
    It 'accepts Force only for Restore' {
        $options = & $entry -Action Restore -BackupPath save -Force
        $LASTEXITCODE | Should -Be 0
        $options.Force | Should -BeTrue
        foreach ($action in 'Apply','Test') {
            & $entry -Action $action -BackupPath save -DefinitionPath match -Force 2>$null
            $LASTEXITCODE | Should -Be 1
        }
    }
    It 'passes WhatIf and explicit Confirm switches for <Action>' -ForEach @(
        @{Action='Apply'}, @{Action='Restore'}
    ) {
        $options = & $entry -Action $Action -BackupPath save -WhatIf -Confirm
        $LASTEXITCODE | Should -Be 0
        $options.WhatIf | Should -BeTrue
        $options.Confirm | Should -BeTrue
        $options = & $entry -Action $Action -BackupPath save -Confirm:$false
        $options.ContainsKey('Confirm') | Should -BeTrue
        $options.Confirm | Should -BeFalse
        $options = & $entry -Action $Action -BackupPath save
        $options.ContainsKey('Confirm') | Should -BeFalse
    }
}

Import-Module "$PSScriptRoot/../../src/WinPolicy/WinPolicy.psd1" -Force
InModuleScope WinPolicy {
    Describe 'Native process output' {
        BeforeAll {
            $program = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
            function Invoke-FixtureProcess($Code) {
                $source = "[Console]::Error.WriteLine('progress'); [Console]::WriteLine('output'); exit $Code"
                $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($source))
                Invoke-Native $program @('-NoProfile','-NonInteractive','-EncodedCommand',$encoded)
            }
        }
        It 'returns stdout only for success with stderr' {
            @(Invoke-FixtureProcess 0) -join ',' | Should -BeExactly 'output'
        }
        It 'includes the status, stdout and stderr in the failure' {
            $message = try { Invoke-FixtureProcess 17 } catch { $_.Exception.Message }
            $message | Should -Match 'failed \(17\)'
            $message | Should -Match 'progress'
            $message | Should -Match 'output'
        }
    }
}
