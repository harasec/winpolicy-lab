Describe 'Invoke-WinPolicy' {
    BeforeAll {
        $entry = Join-Path $TestDrive 'Invoke-WinPolicy.ps1'
        Copy-Item "$PSScriptRoot/../../Invoke-WinPolicy.ps1" $entry
        $folder = Join-Path $TestDrive 'src/WinPolicy'
        [void][IO.Directory]::CreateDirectory($folder)
        Set-Content "$folder/WinPolicy.psd1" "@{RootModule='Stub.psm1';ModuleVersion='1.0'}"
        Set-Content "$folder/Stub.psm1" @'
function Test-LocalPolicy($DefinitionPath,$Profile,[switch]$Effective,$Include,$Exclude,$ExceptionPath) {
    if ($DefinitionPath -eq 'selection') {
        if (($Include -join '/') -ne '18.10/2.3.11' -or ($Exclude -join '/') -ne 'X/Y' -or
            $ExceptionPath -ne 'skip.json') { throw 'Missing selection' }
        return [pscustomobject]@{Status='Exception';InDesiredState=$null}
    }
    if ($DefinitionPath -eq 'missing') {
        [pscustomobject]@{Status='Exception';InDesiredState=$null}
        return [pscustomobject]@{Status='NotEvaluated';InDesiredState=$false}
    }
    if ($DefinitionPath -eq 'profiles') {
        if (!$Effective -or ($Profile -join '/') -ne 'A/B') { throw 'Missing profiles' }
        return [pscustomobject]@{Status='Compliant';InDesiredState=$true}
    }
    if ($DefinitionPath -eq 'error') { throw 'test error' }
    $status = if ($DefinitionPath -eq 'match') { 'Compliant' } else { 'NonCompliant' }
    [pscustomobject]@{InDesiredState=($DefinitionPath -eq 'match');Status=$status}
}
function Set-LocalPolicy {
    [CmdletBinding(SupportsShouldProcess)]
    param($DefinitionPath,$BackupPath,$LgpoPath,$Profile,$Include,$Exclude,$ExceptionPath)
    if ($BackupPath -eq 'record') { Set-Content "$PSScriptRoot/received.txt" $DefinitionPath,$LgpoPath }
    $PSBoundParameters
}
function Restore-LocalPolicy {
    [CmdletBinding(SupportsShouldProcess)]
    param($BackupPath,$LgpoPath,[switch]$Force)
    $PSBoundParameters
}
function Export-PolicyReport {
    [CmdletBinding(SupportsShouldProcess)]
    param($DefinitionPath,$ReportPath,$TemplatePath,$CandidatePath,$Profile,$Include,$Exclude,$ExceptionPath,[switch]$Effective)
    if ($DefinitionPath -eq 'error') { throw 'report error' }
    [pscustomobject]@{NonCompliant=1; Options=$PSBoundParameters}
}
function Find-PolicyDrift {
    [CmdletBinding(SupportsShouldProcess)]
    param($DefinitionPath,$Path,$Profile,$Include,$Exclude,$ExceptionPath,[switch]$EventLog)
    if ($DefinitionPath -eq 'error') { throw 'drift error' }
    if ($DefinitionPath -eq 'match') { Write-Warning 'Skipping user policies'; return }
    if ($DefinitionPath -eq 'first') { Write-Warning 'Not compared: no earlier state'; return }
    [pscustomobject]@{Change='Changed'; Options=$PSBoundParameters}
}
function Export-GpoBackup {
    [CmdletBinding(SupportsShouldProcess)]
    param($DefinitionPath,$Path,$Name,$Profile,$Include,$Exclude,$ExceptionPath)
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
    It 'splits profiles under File and forwards Effective for Test' {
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
        $message = & $entry -Action Apply -BackupPath save -Profile 1.10,2 2>&1
        $LASTEXITCODE | Should -Be 1
        "$message" | Should -Match 'quot'
    }
    It 'preserves quoted selectors, splits File arguments and uses the status for exceptions' {
        $program = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        & $program -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $entry -Action Test `
            -DefinitionPath selection -Include '18.10,2.3.11' -Exclude 'X,Y' -ExceptionPath skip.json | Out-Null
        $LASTEXITCODE | Should -Be 0
        & $entry -Action Test -DefinitionPath missing | Out-Null
        $LASTEXITCODE | Should -Be 2
        $argsReceived=& $entry -Action Apply -BackupPath save -Include ' 18.10 ','X,Y' -Exclude ' B ' -ExceptionPath skip.json
        $argsReceived.Include -join '/' | Should -Be '18.10/X/Y'
        $argsReceived.Exclude -join '/' | Should -Be 'B'
        $argsReceived.ExceptionPath | Should -Be 'skip.json'
    }
    It 'rejects numeric and empty selectors before coercion and forbids all filters on Restore' {
        foreach ($key in 'Include','Exclude','ExceptionPath') {
            $params=@{}
            $params[$key]='x'
            & $entry -Action Restore -BackupPath save @params 2>$null
            $LASTEXITCODE | Should -Be 1
            if ($key -eq 'ExceptionPath') { continue }
            $params[$key]=@(18.10,'2.3.11')
            $message=& $entry -Action Test -DefinitionPath match @params 2>&1
            $LASTEXITCODE | Should -Be 1
            "$message" | Should -Match 'quot'
            $params[$key]='X,,Y'
            & $entry -Action Test -DefinitionPath match @params 2>$null
            $LASTEXITCODE | Should -Be 1
        }
    }
    It 'returns 0 without drift, 2 with drift and 1 on failure, and requires a folder' {
        & $entry -Action Drift -DefinitionPath match -DriftPath state 3>$null | Should -BeNullOrEmpty
        $LASTEXITCODE | Should -Be 0
        & $entry -Action Drift -DefinitionPath first -DriftPath state 3>$null | Should -BeNullOrEmpty
        $LASTEXITCODE | Should -Be 2
        $row = & $entry -Action Drift -DefinitionPath drift -DriftPath state -Profile 'A,B' -Exclude '19' -EventLog -WhatIf
        $LASTEXITCODE | Should -Be 2
        "$($row.Options.Path)/$($row.Options.Profile -join '+')/$($row.Options.Exclude)" | Should -BeExactly 'state/A+B/19'
        $row.Options.EventLog | Should -BeTrue
        $row.Options.WhatIf | Should -BeTrue
        & $entry -Action Drift -DefinitionPath error -DriftPath state 2>$null
        $LASTEXITCODE | Should -Be 1
        foreach ($params in @{}, @{DriftPath=' '}, @{DriftPath='state';BackupPath='save'}, @{DriftPath='state';LgpoPath='x.exe'},
            @{DriftPath='state';Effective=$true}, @{DriftPath='state';ReportPath='x.csv'}) {
            & $entry -Action Drift -DefinitionPath match @params 2>$null
            $LASTEXITCODE | Should -Be 1
        }
        foreach ($params in @{DriftPath='state'}, @{EventLog=$true}) {
            & $entry -Action Test -DefinitionPath match @params 2>$null
            $LASTEXITCODE | Should -Be 1
        }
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
    It 'forwards the selection to Export and requires a folder and a name' {
        $options = & $entry -Action Export -DefinitionPath match -GpoPath out -GpoName 'A B' -Include '1,2' -WhatIf
        $LASTEXITCODE | Should -Be 0
        "$($options.Path)/$($options.Name)/$($options.Include -join '+')" | Should -BeExactly 'out/A B/1+2'
        $options.WhatIf | Should -BeTrue
        foreach ($params in @{GpoPath='out'}, @{GpoName='A'}, @{GpoPath='out';GpoName='A';BackupPath='save'},
            @{GpoPath='out';GpoName='A';LgpoPath='x.exe'}, @{GpoPath='out';GpoName='A';Effective=$true}) {
            & $entry -Action Export -DefinitionPath match @params 2>$null
            $LASTEXITCODE | Should -Be 1
        }
        foreach ($name in 'GpoPath','GpoName') {
            $params = @{$name='x'}
            & $entry -Action Test -DefinitionPath match @params 2>$null
            $LASTEXITCODE | Should -Be 1
        }
    }
    It 'forwards report options and returns success even with drift' {
        $params = @{
            DefinitionPath='sample'; ReportPath='out.csv'; TemplatePath='local'; CandidatePath=@('first','second')
            Profile='A,B'; Include='One,Two'; Exclude='Three'; ExceptionPath='skip.json'
        }
        $result = & $entry -Action Report @params -Effective -WhatIf -Confirm:$false
        $LASTEXITCODE | Should -Be 0
        $result.NonCompliant | Should -Be 1
        foreach ($key in $params.Keys) { $result.Options[$key] -join ',' | Should -Be ($params[$key] -join ',') }
        $result.Options.Effective | Should -BeTrue
        $result.Options.WhatIf | Should -BeTrue
        $result.Options.Confirm | Should -BeFalse
        $result = & $entry -Action Report -ReportPath file.html
        $LASTEXITCODE | Should -Be 0
        $result.Options.ContainsKey('TemplatePath') | Should -BeFalse
    }
    It 'rejects invalid report arguments and propagates report failures' {
        foreach ($params in @{}, @{ReportPath=' '}, @{ReportPath='a.csv'; BackupPath='save'},
            @{ReportPath='a.csv'; LgpoPath='tool'}, @{ReportPath='a.csv'; GpoPath='gpo'},
            @{ReportPath='a.csv'; DefinitionPath='error'}) {
            & $entry -Action Report @params 2>$null
            $LASTEXITCODE | Should -Be 1
        }
        foreach ($name in 'ReportPath','TemplatePath','CandidatePath') {
            $params = @{$name='x'}
            & $entry -Action Test -DefinitionPath match @params 2>$null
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
    Describe 'Domain membership' {
        It 'reports <Expected> for join status <Status>' -ForEach @(
            @{Status=0; Expected=$false}, @{Status=1; Expected=$false}, @{Status=2; Expected=$false}, @{Status=3; Expected=$true}
        ) {
            $script:join = $Status
            Mock Get-JoinStatus { $script:join }
            Test-DomainMember | Should -Be $Expected
        }
    }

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
