Import-Module "$PSScriptRoot/../../src/WinPolicy/WinPolicy.psd1" -Force

InModuleScope WinPolicy {
    Describe 'Policy drift' {
        BeforeEach {
            $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            $folder = Join-Path $dir 'state'
            [void][IO.Directory]::CreateDirectory($folder)
            $def = "$dir/policies.json"
            $items = @(
                @{id='title';ref='1.10';type='registry';key='K';name='Title';kind='SZ';value='a';description='日本語'}
                @{id='number';type='registry';key='K';name='Number';kind='DWORD';value=3;description='Number';accept=@{min=1;max=5}}
                @{id='list';type='registry';key='K';name='List';kind='MULTI_SZ';value=@('x','y');description='List'}
                @{id='right';type='right';name='SeTcbPrivilege';value=@();description='Rights'}
                @{id='person';type='registry';key='K';name='User';scope='user';kind='DWORD';value=1;description='User'}
            )
            ConvertTo-Json -InputObject $items -Depth 5 | Set-Content $def -Encoding UTF8
            $actual = @{title='a'; number=3; list=@('x','y'); right=@()}
            $script:events = [Collections.Generic.List[object]]::new()
            Mock Confirm-Environment {}
            Mock Write-DriftEvent { $script:events.Add([pscustomobject]@{Id=$Id; Message=$Message}) }
            Mock Get-PolicyResult {
                foreach ($item in $Items) {
                    $valid = switch ($item.id) {
                        number { $actual.number -ge 1 -and $actual.number -le 5 }
                        right { !@($actual.right).Count }
                        default { "$($actual[$item.id])" -ceq "$($item.value)" }
                    }
                    Format-PolicyResult $item $actual[$item.id] $null $valid
                }
            }
            function Find-Drift { @(Find-PolicyDrift $def $folder -WarningAction SilentlyContinue @args) }
            function Get-State { @([IO.Directory]::GetFiles($folder) | Sort-Object) }
        }

        It 'saves the state and returns nothing while every setting is in order' {
            (Find-Drift).Count | Should -Be 0
            $files = @(Get-State)
            $files.Count | Should -Be 1
            [IO.Path]::GetFileName($files[0]) | Should -Match "\Apolicy-$([regex]::Escape([Environment]::MachineName))-\d{8}T\d{9}Z\.csv\z"
            [IO.File]::ReadAllBytes($files[0])[0..2] -join ',' | Should -Be '239,187,191'
            $rows = @(Import-Csv $files[0] -Encoding UTF8)
            $rows.Id -join ',' | Should -BeExactly 'title,number,list,right'
            $rows.Actual -join '|' | Should -BeExactly '"a"|3|["x", "y"]|[]'
            $rows[0].Ref | Should -BeExactly '1.10'
            $rows[0].Description | Should -BeExactly '日本語'
            Should -Invoke Get-PolicyResult -ParameterFilter { $Effective -and 'person' -notin $Items.id }
            (Find-Drift).Count | Should -Be 0
            (Get-State).Count | Should -Be 2
        }

        It 'reports what failed at the first run and keeps reporting it' {
            $actual.number = 9
            foreach ($run in 1,2) {
                $rows = Find-Drift
                $rows.Count | Should -Be 1
                $rows[0].Id | Should -BeExactly 'number'
                $rows[0].Change | Should -BeExactly 'NonCompliant'
                $rows[0].Actual | Should -BeExactly '9'
                $rows[0].Desired | Should -BeExactly '3'
            }
        }

        It 'reports a changed value once when it is still acceptable' {
            $null = Find-Drift
            $actual.number = 5
            $rows = Find-Drift
            $rows.Count | Should -Be 1
            $rows[0].Change | Should -BeExactly 'Changed'
            "$($rows[0].PreviousStatus) $($rows[0].Previous) $($rows[0].Status) $($rows[0].Actual)" | Should -BeExactly 'Compliant 3 Compliant 5'
            (Find-Drift).Count | Should -Be 0
        }

        It 'tells <Name> apart' -ForEach @(
            @{Name='a missing value and an empty text'; Id='title'; From=$null; To=''}
            @{Name='upper and lower case'; Id='title'; From='a'; To='A'}
            @{Name='a number and a text'; Id='title'; From=1; To='1'}
            @{Name='characters that a culture ignores'; Id='title'; From='a'; To="a$([char]0x00AD)"}
            @{Name='a new line'; Id='title'; From="a`r`nb"; To='a b'}
            @{Name='a single line feed'; Id='title'; From="a`nb"; To="a`r`nb"}
            @{Name='no value and an empty list'; Id='list'; From=$null; To=@()}
            @{Name='one entry and two entries'; Id='list'; From=@('x", "y'); To=@('x','y')}
            @{Name='the order of a list'; Id='list'; From=@('x','y'); To=@('y','x')}
        ) {
            $actual[$Id] = $From
            $null = Find-Drift
            @(Find-Drift | Where-Object Change -eq Changed).Count | Should -Be 0
            $actual[$Id] = $To
            @(Find-Drift | Where-Object Change -eq Changed).Id | Should -BeExactly $Id
        }

        It 'does not care about the order of accounts' {
            $actual.right = @('S-1-5-32-544','S-1-5-19')
            $null = Find-Drift
            $actual.right = @('S-1-5-19','S-1-5-32-544')
            (Find-Drift).Change | Should -BeExactly 'NonCompliant'
        }

        It 'warns when the selection differs, and does not call the new items changed' {
            $null = Find-Drift -Exclude 'number','list'
            $rows = @(Find-PolicyDrift $def $folder -Exclude 'title' -WarningVariable warnings -WarningAction SilentlyContinue)
            $rows.Count | Should -Be 0
            "$warnings" | Should -Match 'added 2, missing 1'
        }

        It 'reads only the latest state of this computer' {
            $null = Find-Drift
            $file = @(Get-State)[0]
            Set-Content (Join-Path $folder 'policy-OTHER-99990101T000000000Z.csv') 'x'
            Set-Content (Join-Path $folder 'notes.csv') 'x'
            Set-Content "$file.bak" 'x'
            (Find-Drift).Count | Should -Be 0
        }

        It 'stops at a broken state: <Name>' -ForEach @(
            @{Name='empty'; Text=''}
            @{Name='other columns'; Text="A,B`n1,2"}
            @{Name='cut off'; Text="Ref,Id,Description,Status,Actual`n1,title"}
            @{Name='twice'; Text="Ref,Id,Description,Status,Actual`n1,title,x,Compliant,1`n1,title,x,Compliant,1"}
        ) {
            $null = Find-Drift
            [IO.File]::WriteAllText(@(Get-State)[0],$Text)
            { Find-Drift } | Should -Throw '*state*'
            (Get-State).Count | Should -Be 1
        }

        It 'stops when the clock is behind the latest state' {
            $null = Find-Drift
            $file = @(Get-State)[0]
            [IO.File]::Move($file,($file -replace '\d{8}T','99981231T'))
            { Find-Drift } | Should -Throw '*clock*'
            (Get-State).Count | Should -Be 1
        }

        It 'needs a folder that exists' {
            { Find-PolicyDrift $def "$dir/none" } | Should -Throw '*folder*'
            { Find-PolicyDrift $def $def } | Should -Throw '*folder*'
            { Find-PolicyDrift $def 'Env:\' } | Should -Throw '*folder*'
        }

        It 'writes nothing with WhatIf' {
            $actual.number = 9
            (Find-Drift -WhatIf -EventLog).Count | Should -Be 1
            (Get-State).Count | Should -Be 0
            $script:events.Count | Should -Be 0
        }

        It 'writes one event for each result, with names and without values' {
            $null = Find-Drift
            $script:events.Count | Should -Be 0
            $null = Find-Drift -EventLog
            $actual.title = 'secret'
            $null = Find-Drift -EventLog
            $actual.title = 'a'
            $actual.number = 9
            $null = Find-Drift -EventLog
            $script:events.Id -join ',' | Should -Be '100,101,101'
            $script:events[0].Message | Should -Match 'Checked 4'
            $script:events[1].Message | Should -Match 'Changed since the last run: 1 \(title\)'
            $script:events[1].Message | Should -Match 'Non-compliant: 1 \(title\)'
            $script:events[2].Message | Should -Match 'Changed since the last run: 2 \(title, number\)'
            $script:events[2].Message | Should -Match 'Non-compliant: 1 \(number\)'
            "$($script:events.Message)" | Should -Not -Match 'secret'
        }

        It 'keeps the list in an event short' {
            Format-DriftList (1..30) | Should -BeExactly "30 ($((1..20) -join ', '), and 10 more)"
            Format-DriftList @() | Should -BeExactly '0'
        }

        It 'writes an event about a failure and still fails' {
            Mock Get-PolicyResult { throw 'cannot read' }
            { Find-Drift -EventLog } | Should -Throw 'cannot read'
            $script:events.Id -join ',' | Should -Be '102'
            $script:events[0].Message | Should -Match 'cannot read'
            Mock Write-DriftEvent { throw 'no log' }
            { Find-Drift -EventLog } | Should -Throw 'cannot read'
        }

        It 'does not take a run as done when the event cannot be written' {
            Mock Write-DriftEvent { throw 'no log' }
            { Find-Drift -EventLog } | Should -Throw 'no log'
            (Get-State).Count | Should -Be 0
        }
    }
}
