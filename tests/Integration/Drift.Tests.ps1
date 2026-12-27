$skip = $env:OS -ne 'Windows_NT' -or $env:WINPOLICY_INTEGRATION -ne '1'
Describe 'Policy drift' -Skip:$skip {
    BeforeAll {
        $root = (Resolve-Path "$PSScriptRoot/../..").Path
        Import-Module "$root/src/WinPolicy/WinPolicy.psd1" -Force
        $task = 'WinPolicy drift test'
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
        $name = 'NoDriveTypeAutoRun'
        $old = Get-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue
        $folder = Join-Path $TestDrive 'state'
        [void](New-Item -ItemType Directory $folder)
        $start = Get-Date
        function Get-Change($Rows) { @($Rows | Where-Object Change -eq Changed | ForEach-Object { $_.Id }) }
        function Invoke-Drift {
            Start-ScheduledTask -TaskName $task
            $limit = (Get-Date).AddMinutes(2)
            do { Start-Sleep -Seconds 1 } while ((Get-ScheduledTask -TaskName $task).State -eq 'Running' -and (Get-Date) -lt $limit)
            (Get-ScheduledTaskInfo -TaskName $task).LastTaskResult
        }
        function Get-LastEvent { Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='WinPolicy'; StartTime=$start} -MaxEvents 1 }
    }
    AfterAll {
        if ($skip) { return }
        Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
        if ($old) { Set-ItemProperty -LiteralPath $key -Name $name -Value $old.$name }
        else { Remove-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue }
    }

    It 'reads the same values from every kind of setting again' {
        $types = Join-Path $TestDrive 'types'
        [void](New-Item -ItemType Directory $types)
        $null = Find-PolicyDrift "$root/tests/Integration/types.json" $types
        Get-Change (Find-PolicyDrift "$root/tests/Integration/types.json" $types) | Should -BeNullOrEmpty
        $states = @(Get-ChildItem $types | Sort-Object Name | ForEach-Object { Get-Content $_.FullName -Raw -Encoding UTF8 })
        $states.Count | Should -Be 2
        $states[1] | Should -BeExactly $states[0]
    }

    It 'does not repeat the text of a broken definition' {
        $broken = Join-Path $TestDrive 'broken.json'
        foreach ($text in '[{"id":"title" "value":"secret"}]','[{"id":"title","value":secret}]') {
            $text | Set-Content $broken -Encoding UTF8
            $message = try { Find-PolicyDrift $broken $TestDrive; '' } catch { $_.Exception.Message }
            $message | Should -Match 'Invalid JSON in .*broken\.json'
            $message | Should -Not -Match 'secret'
        }
    }

    It 'runs as a task of SYSTEM, and leaves a result code and an event' {
        $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$root\Invoke-WinPolicy.ps1`" -Action Drift -Include disable-autoplay -DriftPath `"$folder`" -EventLog"
        [void](Register-ScheduledTask -TaskName $task -User SYSTEM -RunLevel Highest -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument $arguments))
        if (!(Test-Path -LiteralPath $key)) { [void](New-Item $key -Force) }
        Set-ItemProperty -LiteralPath $key -Name $name -Value 255 -Type DWord
        Invoke-Drift | Should -Be 2
        $entry = Get-LastEvent
        $entry.Id | Should -Be 101
        $entry.Message | Should -Match 'Not compared: no earlier state'
        Invoke-Drift | Should -Be 0
        $entry = Get-LastEvent
        $entry.Id | Should -Be 100
        $entry.Message | Should -Match 'Checked 1 settings'

        Set-ItemProperty -LiteralPath $key -Name $name -Value 145 -Type DWord
        Invoke-Drift | Should -Be 2
        (Get-LastEvent).Message | Should -Match 'Changed since the last run: 1 \(disable-autoplay\)'
        (Get-LastEvent).Message | Should -Match 'Non-compliant: 1 \(disable-autoplay\)'
        (Get-ChildItem $folder).Count | Should -Be 3

        Remove-Item $folder -Recurse
        Invoke-Drift | Should -Be 1
        (Get-LastEvent).Id | Should -Be 102
    }
}
