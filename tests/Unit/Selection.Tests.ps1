Import-Module "$PSScriptRoot/../../src/WinPolicy/WinPolicy.psd1" -Force

InModuleScope WinPolicy {
    Describe 'Item selection and exceptions' {
        BeforeAll {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/PolicyFixture.ps1"
        }

        BeforeEach {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/Initialize-Fixture.ps1"
            $base=@{type='registry';key='K';kind='DWORD';value=1;description='test'}
            $first=$base+@{id='First';ref='2.3.1';name='One';profiles=@('A')}
            $second=$base+@{id='Second';ref='2.3.11.7';name='Two';profiles=@('A')}
            $third=$base+@{id='First.child';ref='2.3.11.7';name='Three';profiles=@('B')}
            $last=$base+@{id='Last';ref='Lab.A';name='Last'}
            Write-FixtureDefinition @($first,$second,$third,$last)
            $exceptions=Join-Path $script:dir 'exceptions.json'
            '[{"id":" 2.3.11 ", "reason":"Lab only"}]' | Set-Content $exceptions -Encoding UTF8
        }
        It 'matches ids exactly and refs on dot boundaries in definition order' {
            (Test-LocalPolicy $script:def -Include ' first ').Id | Should -Be 'First'
            (Test-LocalPolicy $script:def -Include '2.3.1').Id | Should -Be 'First'
            $rows=@(Test-LocalPolicy $script:def -Include 'lab','2.3.11','second')
            $rows.Id -join ',' | Should -Be 'Second,First.child,Last'
            $rows=@(Test-LocalPolicy $script:def -Exclude 'LAB.a',' 2.3.11.7 ')
            $rows.Id -join ',' | Should -Be 'First'
            $rows=@(Test-LocalPolicy $script:def -Profile ' A ' -Include '2.3' -Exclude 'second')
            $rows.Id -join ',' | Should -Be 'First'
        }
        It 'validates every selector against the profiled list even when not included' {
            $params=@{Profile='A';Include='first';Exclude='second';ExceptionPath=$exceptions}
            (Test-LocalPolicy $script:def @params).Id | Should -Be 'First'
            { Test-LocalPolicy $script:def -Profile A -Include 'First','Last' } | Should -Throw '*Last*'
            { Test-LocalPolicy $script:def -Profile A -Exclude 'First.child' } | Should -Throw '*First.child*'
            { Test-LocalPolicy $script:def -Include '2.3.*' } | Should -Throw '*2.3.*'
            { Test-LocalPolicy $script:def -Exclude 'first','typo' } | Should -Throw '*typo*'
            '[{"id":"Last","reason":"test"}]' | Set-Content $exceptions -Encoding UTF8
            { Test-LocalPolicy $script:def @params } | Should -Throw '*Last*'
            { Test-LocalPolicy $script:def -Include 'First' -Exclude 'first' } | Should -Throw
        }
        It 'rejects numeric and empty elements before reading policy' {
            foreach ($key in 'Include','Exclude') {
                $params=@{}
                $params[$key]=@(18.10,'2.3.11')
                { Test-LocalPolicy $script:def @params } | Should -Throw '*quot*'
                { Backup-LocalPolicy $script:def $script:backup @params } | Should -Throw '*quot*'
                { Set-LocalPolicy $script:def @options @params } | Should -Throw '*quot*'
                $params[$key]=@('First',$null)
                { Test-LocalPolicy $script:def @params } | Should -Throw '*quot*'
                $params[$key]=@('First','  ')
                { Test-LocalPolicy $script:def @params } | Should -Throw
                $params[$key]=@()
                { Test-LocalPolicy $script:def @params } | Should -Throw
            }
            Should -Invoke Invoke-Native -Times 0
        }
        It 'checks all definitions before filtering and checks targets only after exceptions' {
            $second.name=$first.name
            Write-FixtureDefinition @($first,$second)
            { Test-LocalPolicy $script:def -Include '2.3' } | Should -Throw '*Duplicate target*'
            (Test-LocalPolicy $script:def -Include 'First').Id | Should -Be 'First'
            (Test-LocalPolicy $script:def -Exclude 'first').Id | Should -Be 'Second'
            $rows=@(Test-LocalPolicy $script:def -ExceptionPath $exceptions)
            $rows.Status -join ',' | Should -Be 'NonCompliant,Exception'
            $second.bad=1
            Write-FixtureDefinition @($first,$second)
            { Test-LocalPolicy $script:def -Include 'First' } | Should -Throw '*bad*'
        }
        It 'rejects invalid exception files before any export' {
            foreach ($json in @(
                'null','{}','[null]','["First"]','[{"id":"First"}]','[{"reason":"r"}]',
                '[{"id":1,"reason":"r"}]','[{"id":"First","reason":2}]',
                '[{"id":" ","reason":"r"}]','[{"id":"First","reason":" "}]',
                '[{"id":"First","reason":"r","extra":true}]',
                '[{"id":"First","reason":"a"},{"id":" first ","reason":"b"}]'
            )) {
                Set-Content $exceptions $json -Encoding UTF8
                { Test-LocalPolicy $script:def -ExceptionPath $exceptions } | Should -Throw
            }
            Should -Invoke Invoke-Native -Times 0
        }
        It 'reports exceptions without evaluating them and omits temporary exclusions' {
            $script:sim.registry.One=@{Exists=$true;Kind='DWord';Value=1}
            $rows=@(Test-LocalPolicy $script:def -Effective -ExceptionPath $exceptions -Exclude 'first.child')
            $rows.Id -join ',' | Should -Be 'First,Second,Last'
            $rows.Status -join ',' | Should -Be 'Compliant,Exception,NonCompliant'
            $rows[0].Reason | Should -BeNullOrEmpty
            $rows[1].Reason | Should -BeExactly 'Lab only'
            $rows[1].Ref | Should -Be '2.3.11.7'
            ($null -eq $rows[1].InDesiredState) | Should -BeTrue
            ($null -eq $rows[1].Actual) | Should -BeTrue
            $rows[2].Reason | Should -BeNullOrEmpty
            Should -Invoke Read-RawValue -Times 0 -ParameterFilter { $Item.name -in 'Two','Three' }
        }
        It 'allows only exceptions for Test and requires actual targets for writes' {
            $params=@{Include='2.3.11';ExceptionPath=$exceptions}
            $rows=@(Test-LocalPolicy $script:def @params)
            $rows.Status -join ',' | Should -Be 'Exception,Exception'
            { Set-LocalPolicy $script:def @options @params } | Should -Throw
            { Backup-LocalPolicy $script:def $script:backup @params } | Should -Throw
            Test-Path $script:backup | Should -BeFalse
            Should -Invoke Invoke-Native -Times 0
        }
        It 'distinguishes missing hives from noncompliance and skips excepted user items' {
            $first.scope='user'
            $second.scope='user'
            Write-FixtureDefinition @($first,$second)
            Mock Get-UserHiveName {}
            $rows=@(Test-LocalPolicy $script:def -Effective -ExceptionPath $exceptions -WarningVariable w)
            $rows.Status -join ',' | Should -Be 'NotEvaluated,Exception'
            $rows[0].InDesiredState | Should -BeFalse
            $rows[0].Reason | Should -BeNullOrEmpty
            @($w).Count | Should -Be 1
        }
        It 'keeps distinct reasons in file order for overlapping selectors' {
            '[{"id":"2.3","reason":"common"},{"id":"Second","reason":"specific"}]' | Set-Content $exceptions -Encoding UTF8
            $rows=@(Test-LocalPolicy $script:def -Profile A -ExceptionPath $exceptions)
            $rows.Count | Should -Be 2
            $rows[0].Reason | Should -BeExactly 'common'
            $rows[1].Reason | Should -BeExactly "common`nspecific"
            Should -Invoke Invoke-Native -Times 0
        }
        It 'keeps the three lockout values together only when restoring' {
            $base=@{type='security';section='System Access';description='interval';value=20}
            Write-FixtureDefinition @(
                $script:items[5]
                ($base+@{id='reset';name='ResetLockoutCount'})
                ($base+@{id='duration';name='LockoutDuration'})
            )
            '[{"id":"duration","reason":"lab"}]' | Set-Content $exceptions -Encoding UTF8
            Set-LocalPolicy $script:def @options -Exclude 'reset' -ExceptionPath $exceptions
            $script:sim.inf | Should -Contain 'LockoutBadCount = 5'
            $script:sim.inf -join ',' | Should -Not -Match 'ResetLockoutCount|LockoutDuration'
            @(Read-Definition "$script:backup/definition.json").Count | Should -Be 1
            Restore-LocalPolicy @options
            $script:sim.inf | Should -Contain 'LockoutBadCount = 0'
            $script:sim.inf | Should -Contain 'ResetLockoutCount = 30'
            $script:sim.inf | Should -Contain 'LockoutDuration = 30'
        }
        It 'saves only selected definitions and never reads or writes excluded values' {
            $params=@{Profile=@('A','B');Include='2.3';Exclude='first.child';ExceptionPath=$exceptions}
            Backup-LocalPolicy $script:def "$script:backup-manual" @params
            $rows=@(Set-LocalPolicy $script:def @options @params)
            $rows.Id -join ',' | Should -Be 'First'
            $rows[0].Status | Should -Be 'Compliant'
            foreach ($path in "$script:backup-manual",$script:backup) {
                $saved=@(Read-Definition "$path/definition.json")
                $saved.id -join ',' | Should -Be 'First'
                (Import-Clixml "$path/state.xml").Raw.Count | Should -Be 1
            }
            $script:sim.text | Should -Not -Contain 'Two'
            $script:sim.text | Should -Not -Contain 'Three'
            Restore-LocalPolicy @options
            Should -Invoke Read-RawValue -Times 0 -ParameterFilter { $Item.name -ne 'One' }
            Should -Invoke Write-RawValue -Times 0 -ParameterFilter { $Item.name -ne 'One' }
        }
    }
}
