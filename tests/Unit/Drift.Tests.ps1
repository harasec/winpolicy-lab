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
            Mock Write-DriftEvent { $script:events.Add([pscustomobject]@{Id=$Id; Type="$Type"; Message=$Message}) }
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
            @(Find-Drift).Count | Should -Be 0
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
            @(Find-Drift).Count | Should -Be 0
            @(Get-State).Count | Should -Be 2
        }

        It 'reports what failed at the first run and keeps reporting it' {
            $actual.number = 9
            foreach ($run in 1,2) {
                $rows = @(Find-Drift)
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
            $rows = @(Find-Drift)
            $rows.Count | Should -Be 1
            $rows[0].Change | Should -BeExactly 'Changed'
            "$($rows[0].PreviousStatus) $($rows[0].Previous) $($rows[0].Status) $($rows[0].Actual)" | Should -BeExactly 'Compliant 3 Compliant 5'
            @(Find-Drift).Count | Should -Be 0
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

        It 'says when there is nothing to compare with' {
            $null = Find-PolicyDrift $def $folder -EventLog -WarningVariable warnings -WarningAction SilentlyContinue
            "$warnings" | Should -Match 'Not compared: no earlier state'
            "$($script:events[0].Id) $($script:events[0].Type)" | Should -Be '101 Warning'
            $script:events[0].Message | Should -Match 'Not compared: no earlier state'
            $script:events[0].Message | Should -Not -Match 'No policy drift'
        }

        It 'says which settings it could not compare, and does not call the new ones changed' {
            $null = Find-Drift -Exclude 'number','list'
            $rows = @(Find-PolicyDrift $def $folder -Exclude 'title' -EventLog -WarningVariable warnings -WarningAction SilentlyContinue)
            $rows.Count | Should -Be 0
            "$warnings" | Should -Match 'Not compared: new 2 \(number, list\), gone 1 \(title\)'
            "$($script:events[0].Id) $($script:events[0].Type)" | Should -Be '101 Warning'
            $script:events[0].Message | Should -Match 'new 2 \(number, list\), gone 1 \(title\)'
            $null = Find-Drift -Exclude 'title' -EventLog
            "$($script:events[1].Id) $($script:events[1].Type)" | Should -Be '100 Information'
        }

        It 'compares an item with the id keys' {
            (Get-Content $def -Raw -Encoding UTF8).Replace('"title"','"keys"') | Set-Content $def -Encoding UTF8
            $actual.keys = 'a'
            $null = Find-Drift
            $null = Find-Drift -EventLog
            $script:events.Id | Should -Be 100
        }

        It 'does not count or save an exception, and says once that it is gone' {
            $actual.number = 9
            $null = Find-Drift
            '[{"id":"number","reason":"accepted"}]' | Set-Content "$dir/exceptions.json" -Encoding UTF8
            foreach ($run in 1,2) { @(Find-Drift -ExceptionPath "$dir/exceptions.json" -EventLog).Count | Should -Be 0 }
            $script:events.Id -join ',' | Should -Be '101,100'
            $script:events[0].Message | Should -Match 'gone 1 \(number\)'
            $script:events[1].Message | Should -Match 'Checked 3 settings\. Exceptions, not checked: 1\.'
            @(Import-Csv @(Get-State)[-1] -Encoding UTF8).Id | Should -Not -Contain 'number'
            { Find-Drift -Include 'number' -ExceptionPath "$dir/exceptions.json" } | Should -Throw '*No applicable*'
        }

        It 'reads only the latest state of this computer' {
            $null = Find-Drift
            $file = @(Get-State)[0]
            Set-Content (Join-Path $folder 'policy-OTHER-99990101T000000000Z.csv') 'x'
            Set-Content (Join-Path $folder 'notes.csv') 'x'
            Set-Content "$file.bak" 'x'
            @(Find-Drift).Count | Should -Be 0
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
            @(Get-State).Count | Should -Be 1
        }

        It 'stops when the clock is behind the latest state' {
            $null = Find-Drift
            $file = @(Get-State)[0]
            [IO.File]::Move($file,($file -replace '\d{8}T','99981231T'))
            { Find-Drift } | Should -Throw '*clock*'
            @(Get-State).Count | Should -Be 1
        }

        It 'needs a folder that exists' {
            { Find-PolicyDrift $def "$dir/none" } | Should -Throw '*folder*'
            { Find-PolicyDrift $def $def } | Should -Throw '*folder*'
            { Find-PolicyDrift $def 'Env:\' } | Should -Throw '*folder*'
        }

        It 'writes nothing with WhatIf' {
            $actual.number = 9
            @(Find-Drift -WhatIf -EventLog).Count | Should -Be 1
            @(Get-State).Count | Should -Be 0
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
            ($script:events | ForEach-Object { "$($_.Id) $($_.Type)" }) -join ',' | Should -Be '100 Information,101 Warning,101 Warning'
            $script:events[0].Message | Should -Match 'Checked 4'
            $script:events[0].Message | Should -Not -Match '\r\n\r\n'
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
            "$($script:events.Id) $($script:events.Type)" | Should -Be '102 Error'
            $script:events[0].Message | Should -Match 'cannot read'
            Mock Write-DriftEvent { throw 'no log' }
            { Find-Drift -EventLog } | Should -Throw 'cannot read'
        }

        It 'cuts a long failure, because Windows refuses an event of more than 32,766 characters' {
            Mock Get-PolicyResult { throw ('x' * 40000) }
            { Find-Drift -EventLog } | Should -Throw
            $script:events[0].Message.Length | Should -BeLessThan 2100
        }

        It 'does not take a run as done when the event cannot be written' {
            Mock Write-DriftEvent { throw 'no log' }
            { Find-Drift -EventLog } | Should -Throw 'no log'
            @(Get-State).Count | Should -Be 0
        }

        It 'writes an event about a state that cannot be saved' {
            Mock Write-DriftState { throw 'disk full' }
            { Find-Drift -EventLog } | Should -Throw 'disk full'
            $script:events.Id -join ',' | Should -Be '101,102'
        }

        It 'does not repeat the text of a broken file: <Name>' -ForEach @(
            @{Name='definition'; Options=@{}; Text='[{"id":"title" "value":"secret"}]'}
            @{Name='definition with a bare word'; Options=@{}; Text='[{"id":"title","value":secret}]'}
            @{Name='exceptions'; Options=@{ExceptionPath='broken'}; Text='[{"id":"title" "reason":"secret"}]'}
        ) {
            $broken = "$dir/broken.json"
            $Text | Set-Content $broken -Encoding UTF8
            if ($Options.Count) { $Options = @{ExceptionPath=$broken}; $source = $def } else { $source = $broken }
            { Find-PolicyDrift $source $folder -EventLog -WarningAction SilentlyContinue @Options } | Should -Throw 'Invalid JSON in *broken.json*'
            $script:events.Id | Should -Be 102
            $script:events[0].Message | Should -Not -Match 'secret'
        }
    }
}
