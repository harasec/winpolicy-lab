Import-Module "$PSScriptRoot/../../src/WinPolicy/WinPolicy.psd1" -Force

InModuleScope WinPolicy {
    Describe 'Safeguards against false results and lockout' {
        BeforeAll {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/PolicyFixture.ps1"
            function New-Right($Id, $Name, $Value, $Accept) {
                $item = @{id=$Id;description='right';type='right';name=$Name;value=@($Value)}
                if ($Accept) { $item.accept = $Accept }
                $item
            }
        }
        BeforeEach {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/Initialize-Fixture.ps1"
            $script:accounts = @{Guest='S-1-5-21-1-1-1-501'; Administrator='S-1-5-21-1-1-1-500'}
            Mock Resolve-AccountSid {
                if (!$script:accounts.ContainsKey($Name)) { throw 'unknown account' }
                $script:accounts[$Name]
            }
        }

        It 'restores rights to the saved SIDs after an account is renamed and its name reused' {
            Write-FixtureDefinition (New-Right 'r' 'SeRemoteInteractiveLogonRight' 'S-1-5-32-544')
            $script:sim.rights.SeRemoteInteractiveLogonRight = 'Administrator,*S-1-5-32-555'
            Set-LocalPolicy $script:def @options | Out-Null
            $script:accounts = @{ops='S-1-5-21-1-1-1-500'; Administrator='S-1-5-21-1-1-1-1050'}
            Restore-LocalPolicy @options
            $script:sim.rights.SeRemoteInteractiveLogonRight | Should -Be '*S-1-5-21-1-1-1-500,*S-1-5-32-555'
        }
        It 'restores a renamed guest and its right in one pass' {
            Write-FixtureDefinition @(
                @{id='g';description='g';type='security';section='System Access';name='NewGuestName';value='Visitor'}
                (New-Right 'r' 'SeDenyInteractiveLogonRight' 'S-1-5-32-546')
            )
            $script:sim.rights.SeDenyInteractiveLogonRight = 'Guest'
            Set-LocalPolicy $script:def @options | Out-Null
            $script:accounts = @{Visitor='S-1-5-21-1-1-1-501'}
            Restore-LocalPolicy @options
            $script:sim.guest | Should -Be 'Guest'
            $script:sim.rights.SeDenyInteractiveLogonRight | Should -Be '*S-1-5-21-1-1-1-501'
        }
        It 'stops before any change when an assigned account cannot be resolved' {
            Write-FixtureDefinition (New-Right 'r' 'SeBatchLogonRight' 'S-1-5-32-544')
            $script:sim.rights.SeBatchLogonRight = 'Removed,*S-1-5-32-551'
            { Set-LocalPolicy $script:def @options } | Should -Throw '*Removed*SeBatchLogonRight*'
            $script:sim.calls.Count | Should -Be 0
        }
        It 'rejects a backup without the saved assignment of a right' {
            Write-FixtureDefinition (New-Right 'r' 'SeBatchLogonRight' 'S-1-5-32-544')
            Set-LocalPolicy $script:def @options | Out-Null
            $state = Import-Clixml "$script:backup/state.xml"
            $state.Rights.Remove('SeBatchLogonRight')
            $state | Export-Clixml "$script:backup/state.xml" -Depth 8
            { Restore-LocalPolicy @options } | Should -Throw '*SeBatchLogonRight*'
        }
        It 'never accepts a negative sentinel as inside a range' {
            $item = @{id='age';description='d';type='security';section='System Access';name='MaximumPasswordAge';value=60}
            Mock Get-FixtureInf {
                '[System Access]'; "MaximumPasswordAge = $($script:sim.age)"
                '[Privilege Rights]'; 'SeChangeNotifyPrivilege = *S-1-1-0'
            }
            $item.accept = @{min=0;max=365}
            Write-FixtureDefinition $item
            foreach ($case in @(@(-1,'NonCompliant'),@(0,'Compliant'),@(365,'Compliant'),@(366,'NonCompliant'))) {
                $script:sim.age = $case[0]
                (Test-LocalPolicy $script:def).Status | Should -Be $case[1]
            }
            $item.accept = @{max=365}
            Write-FixtureDefinition $item
            { Read-Definition $script:def } | Should -Throw '*min*'
        }
        It 'rejects an include rule that nothing could fail' {
            $audit = @{id='a';description='a';type='audit';guid='{0CCE922B-69AE-11D9-BED3-505054503030}';value=0;accept=@{include=$true}}
            foreach ($item in $audit,(New-Right 'r' 'SeTcbPrivilege' @() @{include=$true})) {
                Write-FixtureDefinition $item
                { Read-Definition $script:def } | Should -Throw '*accept*'
            }
        }
        It 'rejects keys that repeat the hive and names that LGPO would alter' {
            $item = @{id='v';description='v';type='registry';key='Software\K';name='V';absent=$true}
            foreach ($hive in 'HKLM','hklm:','HKCU','HKU','HKCR','HKCC','HKEY_LOCAL_MACHINE','HKEY_USERS:','MACHINE') {
                $item.key = "$hive\Software\K"
                Write-FixtureDefinition $item
                { Read-Definition $script:def } | Should -Throw '*key*'
            }
            $item.key = 'Software\HKLM'
            Write-FixtureDefinition $item
            (Read-Definition $script:def).key | Should -Be 'Software\HKLM'
            foreach ($name in ' V','V ',"V`t",';V','(Default)','(default)') {
                $item.name = $name
                Write-FixtureDefinition $item
                { Read-Definition $script:def } | Should -Throw '*name*'
            }
        }
        It 'rejects numeric profile names instead of selecting another profile' {
            $base = @{description='d';type='registry';key='K';kind='DWORD';value=1}
            Write-FixtureDefinition @(($base+@{id='a';name='A';profiles=@('1.1')}),($base+@{id='b';name='B';profiles=@('1.10')}))
            { Test-LocalPolicy $script:def -Profile 1.10,'1.1' } | Should -Throw '*Quote*'
            { Backup-LocalPolicy $script:def $script:backup -Profile 1.10,'1.1' } | Should -Throw '*Quote*'
            { Set-LocalPolicy $script:def @options -Profile 1.10,'1.1' } | Should -Throw '*Quote*'
            (Test-LocalPolicy $script:def -Profile '1.10').Id | Should -Be 'b'
        }
        It 'refuses to apply rights that lock administrators out but still tests them' {
            $cases = @(
                @('SeInteractiveLogonRight','S-1-5-32-554'), @('SeNetworkLogonRight','S-1-5-11')
                @('SeDenyInteractiveLogonRight','S-1-1-0'), @('SeDenyNetworkLogonRight','S-1-5-11')
                @('SeDenyRemoteInteractiveLogonRight','S-1-5-32-544'), @('SeDenyInteractiveLogonRight','S-1-5-32-545')
            )
            foreach ($case in $cases) {
                Write-FixtureDefinition (New-Right 'r' $case[0] $case[1])
                (Test-LocalPolicy $script:def).Status | Should -Be 'NonCompliant'
                { Set-LocalPolicy $script:def @options } | Should -Throw "*$($case[0])*"
                { Set-LocalPolicy $script:def @options -WhatIf } | Should -Throw "*$($case[0])*"
            }
            Test-Path $script:backup | Should -BeFalse
            $script:sim.calls.Count | Should -Be 0
        }
        It 'checks the merged assignment of an include rule for lockout' {
            Write-FixtureDefinition (New-Right 'r' 'SeInteractiveLogonRight' 'S-1-5-32-551' @{include=$true})
            $script:sim.rights.SeInteractiveLogonRight = '*S-1-5-32-545'
            { Set-LocalPolicy $script:def @options } | Should -Throw '*SeInteractiveLogonRight*'
            $script:sim.rights.SeInteractiveLogonRight = '*S-1-5-32-544'
            (Set-LocalPolicy $script:def @options).Status | Should -Be 'Compliant'
        }
        It 'compares restored strings by code unit' {
            $raw = @{Exists=$true;Kind='String';Value='ab'}
            foreach ($text in "a$([char]0x200b)b","a$([char]0xad)b",'AB') {
                Test-RawEquality $raw @{Exists=$true;Kind='String';Value=$text} | Should -BeFalse
            }
            Test-RawEquality @{Exists=$true;Kind='String';Value=[string][char]0x304c} @{
                Exists=$true;Kind='String';Value=([string][char]0x304b+[char]0x3099)
            } | Should -BeFalse
            Test-EmptyMultiString @{Kind='MultiString';Value=@([string][char]0x200b)} | Should -BeFalse
            $item = [pscustomobject]@{value='x';accept=[pscustomobject]@{not=@('ab')}}
            Test-Acceptance $item 'AB' | Should -BeFalse
            Test-Acceptance $item "a$([char]0x200b)b" | Should -BeTrue
        }
        It 'names the item and key of a damaged policy record' {
            Write-FixtureDefinition @{id='bad';description='d';type='registry';key='K';name='V';kind='SZ';value='x'}
            $script:sim.registry.V = @{Exists=$true;Kind='String';Value='x'}
            Mock Read-RegistryPol { [pscustomobject]@{Key='K';Name='V';Type=1;Size=0;Data=[byte[]]@()} }
            { Test-LocalPolicy $script:def } | Should -Throw '*bad*K*'
        }
        It 'does not accept a value written under another key' {
            Write-FixtureDefinition @{id='v';description='v';type='registry';key='K';name='V';kind='DWORD';value=1}
            Mock ConvertTo-LgpoAction { 'DWORD:1' }
            Set-LocalPolicy $script:def @options | Out-Null
            Write-FixtureDefinition @{id='v';description='v';type='registry';key='Other';name='V';kind='DWORD';value=1}
            (Test-LocalPolicy $script:def -Effective).Status | Should -Be 'NonCompliant'
        }
    }
}
