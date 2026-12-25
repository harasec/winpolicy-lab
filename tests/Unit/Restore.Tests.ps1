Import-Module "$PSScriptRoot/../../src/WinPolicy/WinPolicy.psd1" -Force

InModuleScope WinPolicy {
    Describe 'Restore safeguards' {
        BeforeAll {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/PolicyFixture.ps1"
        }

        BeforeEach {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/Initialize-Fixture.ps1"
        }

        It 'requires reverse order for separate changes under one registry key' {
            $script:items[1].key = $script:items[0].key
            Write-FixtureDefinition $script:items[0,1]
            $second = "$script:dir/second"
            Set-LocalPolicy $script:def @options -Include disable-llmnr
            Set-LocalPolicy $script:def $second $script:exe -Include disable-autoplay
            $script:sim.calls = @()
            { Restore-LocalPolicy @options } | Should -Throw '*DNSClient*save*Restore*-Force*'
            $script:sim.calls.Count | Should -Be 0
            Should -Invoke Write-RawValue -Times 0
            Test-Path "$script:backup/restoring.xml" | Should -BeFalse
            Restore-LocalPolicy $second $script:exe
            $script:sim.registry.EnableMulticast.Value | Should -Be 0
            Restore-LocalPolicy @options
            Restore-LocalPolicy @options
            $script:sim.pol.Count | Should -Be 0
            $script:sim.registry.EnableMulticast.Exists | Should -BeFalse
            $script:sim.registry.NoDriveTypeAutoRun.Exists | Should -BeFalse
        }
        It 'requires reverse order for a key and its subkey' {
            $script:items[1].key = "$($script:items[0].key)\Mid\Child"
            Write-FixtureDefinition $script:items[0,1]
            $second = "$script:dir/second"
            Set-LocalPolicy $script:def @options -Include disable-llmnr
            Set-LocalPolicy $script:def $second $script:exe -Include disable-autoplay
            { Restore-LocalPolicy @options } | Should -Throw '*Mid\Child*Restore later backups first*'
            Restore-LocalPolicy $second $script:exe
            Restore-LocalPolicy @options
            $script:sim.pol.Count | Should -Be 0
        }
        It 'accepts a key-only record that restoring a later backup leaves under the same key' {
            Set-LocalPolicy $script:def @options -Include disable-llmnr
            $child = @('Computer',"$($script:items[0].key)\child",'','EMPTY')
            Write-FixturePol "$script:dir/Machine/registry.pol" (@($script:sim.pol) + $child)
            Restore-LocalPolicy @options
            $script:sim.registry.EnableMulticast.Exists | Should -BeFalse
        }
        It 'shortens a long list of changed records' {
            Set-LocalPolicy $script:def @options -Include disable-llmnr
            $extra = foreach ($name in 'a','b','c','d','e') { 'Computer'; $script:items[0].key; $name; 'DWORD:1' }
            Write-FixturePol "$script:dir/Machine/registry.pol" (@($script:sim.pol) + $extra)
            { Restore-LocalPolicy @options } | Should -Throw '*and 2 more changed after Apply*'
        }
        It 'reports each changed security and right id and accepts reordered SIDs' {
            $right = @{id='batch';description='batch';type='right';name='SeBatchLogonRight';value=@('S-1-5-18','S-1-5-19')}
            $items = @($script:items[4],$script:items[6],$right)
            Write-FixtureDefinition $items
            Set-LocalPolicy $script:def @options
            $items[0].value = 12
            $items[1].value = 3
            $right.value = @('S-1-5-20')
            Write-FixtureDefinition $items
            $second = "$script:dir/second"
            Set-LocalPolicy $script:def $second $script:exe
            $script:sim.calls = @()
            { Restore-LocalPolicy @options } | Should -Throw '*MinimumPasswordLength*SeBatchLogonRight*lm-compatibility*save*Restore*-Force*'
            $script:sim.calls.Count | Should -Be 0
            Restore-LocalPolicy $second $script:exe
            $script:sim.rights.SeBatchLogonRight = '*S-1-5-19,*S-1-5-18'
            Restore-LocalPolicy @options
            Restore-LocalPolicy @options
            $script:sim.minimum | Should -Be 8
            $script:sim.registry.LmCompatibilityLevel.Exists | Should -BeFalse
            $script:sim.rights.SeBatchLogonRight | Should -BeNullOrEmpty
        }
        It 'allows later changes with <Mode>' -ForEach @(
            @{Mode='Force'; Force=$true}, @{Mode='an older backup'; Force=$false}
        ) {
            Set-LocalPolicy $script:def @options -Include disable-llmnr,password-length
            if (!$Force) {
                Remove-Item "$script:backup/applied.pol"
                $files = Import-Clixml "$script:backup/applied.xml"
                $files.Remove('Security')
                $files | Export-Clixml "$script:backup/applied.xml" -Depth 4
            }
            Write-FixturePol "$script:dir/Machine/registry.pol" @('Computer',$script:items[0].key,'extra','DWORD:1')
            $script:sim.minimum = 10
            Restore-LocalPolicy @options -Force:$Force
            $script:sim.minimum | Should -Be 8
            $script:sim.pol.Count | Should -Be 0
        }
        It 'blocks both apply and restore before any mutation on a lossy text conversion' {
            $item = $script:items[0]
            Mock Invoke-Native {
                Write-FixturePol $Arguments[3] @('Computer',$script:items[0].key,'extra','SZ:lost')
            } -ParameterFilter { $Arguments[0] -eq '/r' }
            Write-FixturePol "$script:dir/Machine/registry.pol" @('Computer',$item.key,'extra','SZ:original')
            { Set-LocalPolicy $script:def @options } | Should -Throw '*DNSClient*save*extra*'
            { Restore-LocalPolicy @options } | Should -Throw '*DNSClient*save*extra*'
            Should -Invoke Invoke-Native -Times 2 -Exactly -ParameterFilter { $Arguments[0] -eq '/r' }
            Should -Invoke Invoke-Native -Times 0 -ParameterFilter { $Arguments[0] -in '/t','/s','/ac','/force','/restore' }
            Should -Invoke Write-RawValue -Times 0
        }
        It 'rejects unsupported records before conversion or policy changes' {
            $item = $script:items[0]
            Write-FixturePol "$script:dir/Machine/registry.pol" @('Computer',$item.key,'extra','EMPTY')
            { Set-LocalPolicy $script:def @options } | Should -Throw '*DNSClient*save*extra*'
            { Restore-LocalPolicy @options } | Should -Throw '*DNSClient*save*extra*'
            Should -Invoke Invoke-Native -Times 0 -ParameterFilter {
                $Arguments[0] -in '/r','/t','/s','/ac','/force','/restore'
            }
            Should -Invoke Write-RawValue -Times 0
        }
        It 'detects a mismatched binary record after restore' {
            $item = $script:items[0]
            Write-FixtureDefinition @($item)
            Write-FixturePol "$script:dir/Machine/registry.pol" @('Computer',$item.key,'extra','SZ:saved')
            Set-LocalPolicy $script:def @options
            Mock Invoke-Native { } -ParameterFilter { $Arguments[0] -eq '/t' }
            { Restore-LocalPolicy @options } | Should -Throw '*verification*registry.pol*'
        }
        It 'refuses an invalid restore plan even when no registry records need conversion' {
            Mock Get-RestorePlan { throw 'invalid plan' }
            { Set-LocalPolicy $script:def @options } | Should -Throw '*invalid plan*'
            Test-Path "$script:backup/state.xml" | Should -BeTrue
            Should -Invoke Invoke-Native -Times 0 -ParameterFilter { $Arguments[0] -in '/t','/s','/ac','/force' }
        }
        It 'rejects a different GUID, a different name and an old backup' {
            Backup-LocalPolicy $script:def $script:backup
            $file = "$script:backup/state.xml"
            $state = Import-Clixml $file
            $state.Identity.MachineGuid | Should -Be 'machine-1'
            $state.Identity.ComputerName | Should -Be 'host'
            foreach ($identity in @(@{MachineGuid='other';ComputerName='host'},
                @{MachineGuid='machine-1';ComputerName='other'}, $null)) {
                $state.Identity = $identity
                $state | Export-Clixml $file -Depth 8
                { Restore-LocalPolicy @options } | Should -Throw '*machine*'
            }
            $state.PSObject.Properties.Remove('Identity')
            $state | Export-Clixml $file -Depth 8
            { Restore-LocalPolicy @options } | Should -Throw '*machine*'
            $script:sim.calls.Count | Should -Be 0
        }
        It 'does not restore or verify gpt.ini for security-only changes' {
            Write-FixtureDefinition @($script:items[4])
            Set-LocalPolicy $script:def @options
            Set-Content "$script:dir/gpt.ini" 'outside'
            Restore-LocalPolicy @options -WarningAction Stop
            Get-Content "$script:dir/gpt.ini" | Should -Be 'outside'
            Should -Invoke Invoke-Native -Times 0 -ParameterFilter { $Arguments[0] -eq '/r' }
        }
        It 'checks audit.csv again after success and stops before all native calls unless forced' {
            $audit = Join-Path $script:dir $script:localFiles['audit.csv']
            [void][IO.Directory]::CreateDirectory((Split-Path $audit))
            Set-Content $audit 'before'
            Set-Content "$script:dir/gpt.ini" 'before'
            Write-FixturePol "$script:dir/Machine/registry.pol" @('Computer',$script:items[0].key,'other','DWORD:1')
            Set-LocalPolicy $script:def @options
            $applied = Import-Clixml "$script:backup/applied.xml"
            $applied['audit.csv'].Exists | Should -BeTrue
            $applied['audit.csv'].Hash | Should -Be (Get-FileHash $audit).Hash
            Restore-LocalPolicy @options
            Test-Path "$script:backup/restoring.xml" | Should -BeFalse
            Set-Content $audit 'later'
            Remove-Item "$script:dir/gpt.ini"
            $script:sim.blocked = $true
            Mock Invoke-Native { throw "Unexpected $Program" } -ParameterFilter { $script:sim.blocked }
            $message = try { Restore-LocalPolicy @options } catch { $_.Exception.Message }
            $message | Should -Match ([regex]::Escape($audit))
            $message | Should -Match ([regex]::Escape($script:backup))
            $message | Should -Match '-Force'
            Test-Path "$script:backup/restoring.xml" | Should -BeFalse
            Test-Path "$script:dir/gpt.ini" | Should -BeFalse
            Get-Content $audit | Should -Be 'later'
            $script:sim.blocked = $false
            Restore-LocalPolicy @options -Force
            Get-Content $audit | Should -Be 'before'
            Get-Content "$script:dir/gpt.ini" | Should -Be 'before'
        }
        It 'accepts originally absent audit.csv on the next restore and refuses a new file' {
            Write-FixtureDefinition @($script:items[7])
            $audit = Join-Path $script:dir $script:localFiles['audit.csv']
            [void][IO.Directory]::CreateDirectory((Split-Path $audit))
            Mock Invoke-Native {
                Set-Content (Join-Path $script:dir $script:localFiles['audit.csv']) 'applied'
                Invoke-FixtureNative $Program $Arguments
            } -ParameterFilter { $Arguments[0] -eq '/ac' }
            Set-LocalPolicy $script:def @options
            Restore-LocalPolicy @options
            Test-Path $audit | Should -BeFalse
            Restore-LocalPolicy @options -WarningAction Stop
            Set-Content $audit 'later'
            { Restore-LocalPolicy @options } | Should -Throw '*audit.csv*-Force*'
            Get-Content $audit | Should -Be 'later'
            Restore-LocalPolicy @options -Force
            Test-Path $audit | Should -BeFalse
        }
        It 'rechecks gpt.ini after success and repeats the skip warning on retry' {
            Set-LocalPolicy $script:def @options
            Restore-LocalPolicy @options
            Set-Content "$script:dir/gpt.ini" 'later'
            $script:sim.failOnce = $true
            Mock Invoke-Native {
                if ($script:sim.failOnce) { $script:sim.failOnce = $false; throw 'failed refresh' }
            } -ParameterFilter { $Arguments[0] -eq '/force' }
            $message = try { Restore-LocalPolicy @options -WarningVariable first } catch { $_.Exception.Message }
            $message | Should -Match 'failed refresh'
            "$first" | Should -Match 'gpt.ini'
            (Import-Clixml "$script:backup/restoring.xml").Skipped | Should -Contain 'gpt.ini'
            Restore-LocalPolicy @options -WarningVariable retry
            "$retry" | Should -Match 'gpt.ini'
            Get-Content "$script:dir/gpt.ini" | Should -Be 'later'
            Test-Path "$script:backup/restoring.xml" | Should -BeFalse
        }
        It 'reports all differences and overrides the pending file selection with Force' {
            Set-LocalPolicy $script:def @options
            Set-Content "$script:dir/gpt.ini" 'later'
            Mock Invoke-Native {
                $script:sim.minimum = 15
                $script:sim.lockout = 7
            } -ParameterFilter { $Arguments[0] -eq '/s' }
            { Restore-LocalPolicy @options } | Should -Throw '*MinimumPasswordLength*LockoutBadCount*'
            Test-Path "$script:backup/restoring.xml" | Should -BeTrue
            Mock Invoke-Native { Invoke-FixtureNative $Program $Arguments } -ParameterFilter { $Arguments[0] -eq '/s' }
            Restore-LocalPolicy @options -Force -WarningAction Stop
            Test-Path "$script:dir/gpt.ini" | Should -BeFalse
            Test-Path "$script:backup/restoring.xml" | Should -BeFalse
        }
        It 'decides once before LGPO changes gpt.ini' {
            Set-Content "$script:dir/gpt.ini" 'original'
            Mock Invoke-Native {
                Set-Content "$script:dir/gpt.ini" 'applied'
                Invoke-FixtureNative $Program $Arguments
            } -ParameterFilter { $Arguments[0] -eq '/t' }
            Set-LocalPolicy $script:def @options
            Mock Invoke-Native {
                Set-Content "$script:dir/gpt.ini" 'restore'
                Invoke-FixtureNative $Program $Arguments
            } -ParameterFilter { $Arguments[0] -eq '/t' }
            Restore-LocalPolicy @options -WarningAction Stop
            Get-Content "$script:dir/gpt.ini" | Should -Be 'original'
            Restore-LocalPolicy @options -WarningAction Stop
            Get-Content "$script:dir/gpt.ini" | Should -Be 'original'
        }
        It 'finishes a retried restore without mistaking its own changes for outside edits' {
            Set-Content "$script:dir/gpt.ini" 'original'
            Mock Invoke-Native {
                Set-Content "$script:dir/gpt.ini" 'changed by LGPO'
                Invoke-FixtureNative $Program $Arguments
            } -ParameterFilter { $Arguments[0] -eq '/t' }
            Set-LocalPolicy $script:def @options
            $script:sim.failOnce = $true
            Mock Invoke-Native {
                if ($script:sim.failOnce) { $script:sim.failOnce = $false; throw 'template error' }
                Invoke-FixtureNative $Program $Arguments
            } -ParameterFilter { $Arguments[0] -eq '/s' }
            Mock Invoke-Native {
                Set-Content "$script:dir/gpt.ini" 'changed by restore'
                Invoke-FixtureNative $Program $Arguments
            } -ParameterFilter { $Arguments[0] -eq '/t' }
            { Restore-LocalPolicy @options } | Should -Throw '*template error*'
            Get-Content "$script:dir/gpt.ini" | Should -Be 'changed by restore'
            Write-FixturePol "$script:dir/Machine/registry.pol" @('Computer',$script:items[0].key,'partial','DWORD:1')
            $script:sim.minimum = 10
            Restore-LocalPolicy @options -WarningAction Stop
            Get-Content "$script:dir/gpt.ini" | Should -Be 'original'
        }
        It 'keeps the restored audit settings through the next refresh' {
            # Windows clears all audit settings when the extension leaves gpt.ini.
            Mock Invoke-Native {
                Set-Content "$script:dir/gpt.ini" 'audit extension'
                Invoke-FixtureNative $Program $Arguments
            } -ParameterFilter { $Arguments[0] -eq '/ac' }
            Mock Invoke-Native {
                $listed = (Test-Path "$script:dir/gpt.ini") -and
                    (Get-Content "$script:dir/gpt.ini") -eq 'audit extension'
                if (!$listed -and $script:sim.listed) {
                    foreach ($guid in @($script:sim.audit.Keys)) { $script:sim.audit[$guid] = 0 }
                }
                $script:sim.listed = $listed
            } -ParameterFilter { $Arguments[0] -eq '/force' }
            $guids = @($script:items | Where-Object type -eq audit | ForEach-Object { $_.guid })
            foreach ($guid in $guids) { $script:sim.audit[$guid] = 1 }
            Set-LocalPolicy $script:def @options
            Restore-LocalPolicy @options
            Test-Path "$script:dir/gpt.ini" | Should -BeFalse
            Invoke-Native gpupdate.exe @('/force') | Out-Null
            foreach ($guid in $guids) { $script:sim.audit[$guid] | Should -Be 1 }
        }
        It 'includes the backup on refresh failure and restores without a post-apply record' {
            Mock Invoke-Native {
                if (!$script:sim.failed) {
                    $script:sim.failed = $true
                    Set-Content "$script:dir/gpt.ini" 'partial change'
                    throw 'refresh error'
                }
            } -ParameterFilter { $Arguments[0] -eq '/force' }
            { Set-LocalPolicy $script:def @options } | Should -Throw '*Restore from *save*refresh error*'
            Test-Path "$script:backup/applied.xml" | Should -BeFalse
            Restore-LocalPolicy @options
            Test-Path "$script:dir/gpt.ini" | Should -BeFalse
        }
        It 'waits for computer policy before readback and reports the backup on readback failure' {
            Mock Invoke-Native { throw 'readback error' } -ParameterFilter {
                $Arguments[0] -eq '/export' -and $script:sim.calls -contains 'refresh'
            }
            { Set-LocalPolicy $script:def @options } | Should -Throw '*Restore from *save*readback error*'
            Should -Invoke Invoke-Native -Exactly -Times 1 -ParameterFilter {
                $Program -eq 'gpupdate.exe' -and ($Arguments -join ' ') -eq '/force /target:computer /wait:-1'
            }
        }
    }
}
