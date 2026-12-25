Import-Module "$PSScriptRoot/../../src/WinPolicy/WinPolicy.psd1" -Force

InModuleScope WinPolicy {
    Describe 'Account lockout snapshots' {
        BeforeAll {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/PolicyFixture.ps1"
        }

        BeforeEach {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/Initialize-Fixture.ps1"
            $base = @{type='security'; section='System Access'; description='lockout'}
            $admin = $base + @{id='admin'; name='AllowAdministratorLockout'; value=1}
            $lockout = @(
                $script:items[5]
                ($base + @{id='reset'; name='ResetLockoutCount'; value=15})
                ($base + @{id='duration'; name='LockoutDuration'; value=15})
                $admin
            )
            Write-FixtureDefinition $lockout
            $script:sim.intervals = @{LockoutDuration='42'; ResetLockoutCount='23'}
            $script:sim.allow = '0'
            Mock Read-LockoutInterval { $script:sim.intervals.Clone() }
            Mock Get-FixtureInf {
                '[System Access]'
                "LockoutBadCount = $($script:sim.lockout)"
                if ($script:sim.lockout -or $script:sim.includeHidden) {
                    "LockoutDuration = $($script:sim.intervals.LockoutDuration)"
                    "ResetLockoutCount = $($script:sim.intervals.ResetLockoutCount)"
                    if ($null -ne $script:sim.allow) { "AllowAdministratorLockout = $($script:sim.allow)" }
                }
                '[Privilege Rights]'
                'SeChangeNotifyPrivilege = *S-1-1-0'
            }
            Mock Invoke-Native {
                Invoke-FixtureNative $Program $Arguments
                $values = Read-Security $Arguments[1] -AllowMissingRights
                if ($values.ContainsKey('AllowAdministratorLockout')) { $script:sim.allow = $values.AllowAdministratorLockout }
                if ($script:sim.lockout) {
                    foreach ($name in 'LockoutDuration','ResetLockoutCount') {
                        if ($values.ContainsKey($name)) { $script:sim.intervals[$name] = $values[$name] }
                    }
                }
            } -ParameterFilter { $Arguments[0] -eq '/s' }
        }

        It 'compares every lockout value that a restore writes back, even for one changed item' -ForEach @(
            @{First='lockout-threshold'; Later='duration'; Changed='LockoutDuration'; Threshold=0}
            @{First='duration'; Later='lockout-threshold'; Changed='LockoutBadCount'; Threshold=3}
        ) {
            $script:sim.lockout = $Threshold
            $second = "$script:dir/second"
            Set-LocalPolicy $script:def @options -Include $First
            Set-LocalPolicy $script:def $second $script:exe -Include $Later
            $script:sim.calls = @()
            { Restore-LocalPolicy @options } | Should -Throw "*$Changed changed after Apply*"
            $script:sim.calls.Count | Should -Be 0
            Restore-LocalPolicy $second $script:exe
            Restore-LocalPolicy @options
            Restore-LocalPolicy @options
            $script:sim.lockout | Should -Be $Threshold
            if ($Threshold) {
                $script:sim.intervals.LockoutDuration | Should -Be '42'
                $script:sim.intervals.ResetLockoutCount | Should -Be '23'
            }
        }
        It 'stops before any change when a readable setting became hidden' {
            $script:sim.lockout = 3
            Set-LocalPolicy $script:def @options -Include admin
            $script:sim.lockout = 0
            $script:sim.calls = @()
            { Restore-LocalPolicy @options } | Should -Throw '*AllowAdministratorLockout changed after Apply*'
            $script:sim.calls.Count | Should -Be 0
            Test-Path "$script:backup/restoring.xml" | Should -BeFalse
        }
        It 'warns once on backup and skips an unreadable setting alone on restore' {
            Write-FixtureDefinition @($admin)
            Backup-LocalPolicy $script:def $script:backup -WarningVariable saved
            $saved.Count | Should -Be 1
            "$saved" | Should -Match 'AllowAdministratorLockout.*cannot be read.*threshold is 0.*Restore'
            $plan = Get-RestorePlan $script:backup
            $plan.Inf | Should -Not -Contain '[System Access]'
            $script:sim.lockout = 5
            $script:sim.allow = '1'
            Restore-LocalPolicy @options -WarningVariable restored
            $restored.Count | Should -Be 1
            "$restored" | Should -Match 'AllowAdministratorLockout.*not restored'
            $script:sim.calls | Should -Not -Contain '/s'
            Should -Invoke Read-LockoutInterval -Times 0
        }
        It 'warns before applying any change' {
            { Set-LocalPolicy $script:def @options -WarningAction Stop } | Should -Throw '*AllowAdministratorLockout*cannot be read*'
            $script:sim.calls.Count | Should -Be 0
        }
        It 'stops before a change that could be neither checked nor undone' {
            foreach ($id in 'reset','duration') {
                { Set-LocalPolicy $script:def @options -Include admin,$id } | Should -Throw '*AllowAdministratorLockout*LockoutBadCount above 0*'
            }
            $script:sim.calls.Count | Should -Be 0
            Test-Path $script:backup | Should -BeFalse
        }
        It 'stops on a domain member, where a domain GPO can hide the setting again, but still backs up' {
            $script:sim.domain = $true
            { Set-LocalPolicy $script:def @options } | Should -Throw '*AllowAdministratorLockout*domain member*'
            $script:sim.calls.Count | Should -Be 0
            Test-Path $script:backup | Should -BeFalse
            Backup-LocalPolicy $script:def $script:backup -WarningVariable saved
            @($saved -match 'cannot be read').Count | Should -Be 1
            Test-Path "$script:backup/state.xml" | Should -BeTrue
        }
        It 'applies on a domain member while the threshold makes the setting readable' {
            $script:sim.domain = $true
            $script:sim.lockout = 5
            @(Set-LocalPolicy $script:def @options -Include admin).InDesiredState | Should -BeTrue
        }
        It 'warns in a preview that the change cannot be undone' {
            Set-LocalPolicy $script:def @options -WhatIf -WarningVariable preview
            @($preview -match 'cannot be read.*Restore').Count | Should -Be 1
            Test-Path $script:backup | Should -BeFalse
        }
        It 'applies administrator lockout alone while the threshold makes it readable' {
            $script:sim.lockout = 5
            @(Set-LocalPolicy $script:def @options -Include admin -WarningAction Stop).InDesiredState | Should -BeTrue
        }
        It 'rejects missing administrator lockout at threshold <Threshold>' -ForEach @(
            @{Threshold=5}, @{Threshold='00'}, @{Threshold=''}, @{Threshold=('0' + [char]0x200B)}
        ) {
            Write-FixtureDefinition @($admin)
            $script:sim.lockout = $Threshold
            $script:sim.allow = $null
            { Backup-LocalPolicy $script:def $script:backup } | Should -Throw '*Missing or invalid backup for AllowAdministratorLockout*'
        }
        It 'rejects a present but invalid administrator lockout at zero' {
            $script:sim.includeHidden = $true
            $script:sim.allow = 'bad'
            { Backup-LocalPolicy $script:def $script:backup } | Should -Throw '*Missing or invalid backup for AllowAdministratorLockout*'
        }
        It 'still requires other System Access values at zero' {
            Write-FixtureDefinition @($script:items[4])
            { Backup-LocalPolicy $script:def $script:backup } | Should -Throw '*Missing or invalid backup for MinimumPasswordLength*'
        }
        It 'restores and verifies an older backup containing administrator lockout even at zero' {
            $script:sim.includeHidden = $true
            Backup-LocalPolicy $script:def $script:backup -WarningAction Stop
            $script:sim.allow = '1'
            Restore-LocalPolicy @options -WarningAction Stop
            $script:sim.inf | Should -Contain 'AllowAdministratorLockout = 0'
            $script:sim.allow | Should -Be '0'
            $script:sim.includeHidden = $false
            { Restore-LocalPolicy @options } | Should -Throw '*verification failed for AllowAdministratorLockout*'
        }

        Context 'Interval repair' {
            BeforeEach {
                Mock Write-LockoutInterval {
                    $script:sim.calls += 'write'
                    $script:sim.intervals = @{LockoutDuration=[string]$Duration; ResetLockoutCount=[string]$Window}
                }
            }
            It 'warns once per operation, applies all four settings and repairs after both refreshes' {
                Write-FixtureDefinition ($lockout + $script:items[7])
                $rows = @(Set-LocalPolicy $script:def @options -WarningVariable applied)
                $rows.Count | Should -Be 5
                $applied.Count | Should -Be 1
                "$applied" | Should -Match 'AllowAdministratorLockout.*cannot be read.*threshold is 0.*Restore'
                $script:sim.inf | Should -Contain 'AllowAdministratorLockout = 1'
                $script:sim.calls = @()
                Restore-LocalPolicy @options -WarningVariable restored
                $restored.Count | Should -Be 1
                "$restored" | Should -Match 'AllowAdministratorLockout.*not restored'
                $script:sim.inf -join ',' | Should -Not -Match 'AllowAdministratorLockout'
                $script:sim.calls -join ',' | Should -Be '/s,refresh,refresh,write'
                $script:sim.lockout | Should -Be 0
                $script:sim.intervals.LockoutDuration | Should -Be '42'
                $script:sim.intervals.ResetLockoutCount | Should -Be '23'
                Restore-LocalPolicy @options
                Should -Invoke Write-LockoutInterval -Exactly -Times 1
            }
            It 'repairs a single difference in <Name> and preserves indefinite duration' -ForEach @(
                @{Name='LockoutDuration'}, @{Name='ResetLockoutCount'}
            ) {
                $script:sim.intervals.LockoutDuration = '-1'
                Backup-LocalPolicy $script:def $script:backup -Include reset -WarningAction Stop
                $script:sim.intervals[$Name] = '20'
                Restore-LocalPolicy @options -WarningAction Stop
                Should -Invoke Write-LockoutInterval -Exactly -Times 1 -ParameterFilter { $Duration -eq -1 -and $Window -eq 23 }
            }
            It 'does not repair a nonzero original threshold even on a mismatch' {
                $script:sim.lockout = 5
                Backup-LocalPolicy $script:def $script:backup
                $script:sim.intervals.LockoutDuration = '37'
                Mock Invoke-Native {} -ParameterFilter { $Arguments[0] -eq '/s' }
                { Restore-LocalPolicy @options } | Should -Throw '*verification failed for LockoutDuration*'
                Should -Invoke Write-LockoutInterval -Times 0
            }
            It 'still verifies both intervals when the write has no effect' {
                Backup-LocalPolicy $script:def $script:backup -Include duration
                $script:sim.intervals = @{LockoutDuration='15'; ResetLockoutCount='15'}
                Mock Write-LockoutInterval {}
                { Restore-LocalPolicy @options } | Should -Throw '*verification failed for LockoutDuration*ResetLockoutCount*'
            }
            It 'still verifies the threshold after repairing intervals' {
                Backup-LocalPolicy $script:def $script:backup -Include duration
                $script:sim.lockout = 5
                $script:sim.intervals.LockoutDuration = '37'
                Mock Invoke-Native {} -ParameterFilter { $Arguments[0] -eq '/s' }
                { Restore-LocalPolicy @options } | Should -Throw '*verification failed for LockoutBadCount*'
                Should -Invoke Write-LockoutInterval -Exactly -Times 1
            }
        }
        It 'converts minutes to level 3 seconds without scaling the indefinite sentinel' {
            $seconds = ConvertTo-LockoutInterval 42 23
            $seconds.Duration | Should -Be 2520
            $seconds.Window | Should -Be 1380
            $seconds = ConvertTo-LockoutInterval -1 23
            $seconds.Duration | Should -Be -1
            $seconds.Window | Should -Be 1380
        }
        It 'rejects negative intervals other than indefinite duration' {
            { ConvertTo-LockoutInterval -2 23 } | Should -Throw '*Invalid lockout intervals*'
            { ConvertTo-LockoutInterval 42 -1 } | Should -Throw '*Invalid lockout intervals*'
        }
    }
}
