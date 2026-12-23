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
            Test-Path $script:backup | Should -BeFalse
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
            foreach ($rule in @{max=365},@{min=-1;max=365}) {
                $item.accept = $rule
                Write-FixtureDefinition $item
                { Read-Definition $script:def } | Should -Throw '*min*'
            }
        }
        It 'rejects accept rules that nothing could fail' {
            $audit = @{id='a';description='a';type='audit';guid='{0CCE922B-69AE-11D9-BED3-505054503030}';value=0;accept=@{include=$true}}
            $text = @{id='t';description='t';type='registry';key='K';name='V';kind='SZ';value='x';accept=@{not=@()}}
            foreach ($item in $audit,(New-Right 'r' 'SeTcbPrivilege' @() @{include=$true}),$text) {
                Write-FixtureDefinition $item
                { Read-Definition $script:def } | Should -Throw '*accept*'
            }
        }
        It 'rejects keys that repeat the hive and names that LGPO would alter' {
            $item = @{id='v';description='v';type='registry';key='Software\K';name='V';absent=$true}
            foreach ($prefix in 'HKLM\','hklm:\','HKLM:','HKLM::\','HKCU\','HKU\','HKCR\','HKCC\','HKEY_LOCAL_MACHINE\',
                'HKEY_USERS:\','Computer\HKEY_LOCAL_MACHINE\','Registry::HKEY_LOCAL_MACHINE\','MACHINE\') {
                $item.key = "${prefix}Software\K"
                Write-FixtureDefinition $item
                { Read-Definition $script:def } | Should -Throw '*key*'
            }
            foreach ($key in 'Software\HKLM','Software\Machine','HKLMTools\K') {
                $item.key = $key
                Write-FixtureDefinition $item
                (Read-Definition $script:def).key | Should -Be $key
            }
            foreach ($name in ' V','V ',"V`t",';V','(Default)','(default)') {
                $item.name = $name
                Write-FixtureDefinition $item
                { Read-Definition $script:def } | Should -Throw '*name*'
            }
        }
        It 'rejects account settings and audit subcategories that Windows does not have' {
            $path = Join-Path $TestDrive 'unknown.json'
            $account = @{id='item';description='test';type='security';section='System Access'}
            foreach ($case in @{name='MinimumPasswordLenght';value=14}, @{name='MaximumPasswordAge';value='sixty'},
                @{name='NewGuestName';value=1}) {
                ConvertTo-Json -InputObject @($account + $case) | Set-Content $path -Encoding UTF8
                { Read-Definition $path } | Should -Throw '*System Access*item*'
                { Read-Definition $path -Saved } | Should -Not -Throw
            }
            foreach ($code in '0000','920F','924C','9310') {
                $item = @{id='item';description='test';type='audit';value=1;guid="{0CCE$code-69AE-11D9-BED3-505054503030}"}
                ConvertTo-Json -InputObject @($item) | Set-Content $path -Encoding UTF8
                { Read-Definition $path } | Should -Throw '*subcategory*item*'
            }
            foreach ($code in '9210','924B') {
                $item.guid = "{0cce$code-69ae-11d9-bed3-505054503030}"
                ConvertTo-Json -InputObject @($item) | Set-Content $path -Encoding UTF8
                { Read-Definition $path } | Should -Not -Throw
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
                @('SeRemoteInteractiveLogonRight','S-1-5-32-555'), @('SeDenyInteractiveLogonRight','S-1-5-113')
                @('SeDenyInteractiveLogonRight','S-1-5-114'), @('SeNetworkLogonRight','S-1-1-0')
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
        It 'warns when remote logon is denied to local accounts' {
            foreach ($name in 'SeDenyNetworkLogonRight','SeDenyRemoteInteractiveLogonRight') {
                Write-FixtureDefinition (New-Right 'r' $name 'S-1-5-114')
                Set-LocalPolicy $script:def @options -WhatIf -WarningVariable warned -WarningAction SilentlyContinue
                "$warned" | Should -Match "$name.*local administrators"
            }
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
        It 'still restores a backup whose definition newer checks would reject' {
            Write-FixtureDefinition @{id='v';description='v';type='registry';key='Software\K';name='V';kind='DWORD';value=1}
            Set-LocalPolicy $script:def @options | Out-Null
            $path = "$script:backup/definition.json"
            $item = Read-Definition $path
            $item | Add-Member NoteProperty accept ([pscustomobject]@{min=-1})
            ConvertTo-Json -InputObject @($item) -Depth 5 | Set-Content $path -Encoding UTF8
            { Read-Definition $path } | Should -Throw '*min*'
            Restore-LocalPolicy @options
            (Read-RawValue $item).Exists | Should -BeFalse
            $item.key = 'HKLM\Software\K'
            $item.name = ' V'
            ConvertTo-Json -InputObject @($item) -Depth 5 | Set-Content $path -Encoding UTF8
            (Read-Definition $path -Saved).key | Should -Be $item.key
        }
        It 'detects invisible differences in a restored account name' {
            Write-FixtureDefinition @{id='g';description='g';type='security';section='System Access';name='NewGuestName';value='Visitor'}
            Set-LocalPolicy $script:def @options | Out-Null
            Mock Invoke-Native { $script:sim.guest = "Gu$([char]0x200b)est" } -ParameterFilter { $Arguments[0] -eq '/s' }
            { Restore-LocalPolicy @options } | Should -Throw '*NewGuestName*'
        }
        It 'quotes template text that would otherwise be cut or trimmed' {
            $cases = @(
                @('plain text','7,plain text'), @('C:\x','7,C:\x'), @('','7,'), @('a;b','7,"a;b"'), @('a, b','7,"a, b"')
                @('say "x"','7,"say ""x"""'), @(' a','7," a"'), @('a ','7,"a "'), @('end\','7,"end\"')
            )
            foreach ($case in $cases) {
                $item = [pscustomobject]@{id='m';kind='SZ';templateKind='MULTI_SZ';value=$case[0]}
                ConvertTo-InfValue $item | Should -BeExactly $case[1]
            }
            ConvertTo-InfValue ([pscustomobject]@{kind='MULTI_SZ';value=@('a;b','c')}) | Should -BeExactly '7,"a;b",c'
        }
        It 'rejects a comma in a template list but not in a registry list' {
            $item = @{id='m';description='m';type='security';section='Registry Values';key='K';name='L';kind='MULTI_SZ';value=@('x','a,b')}
            Write-FixtureDefinition $item
            { Read-Definition $script:def } | Should -Throw '*comma*'
            $item.type = 'registry'
            $item.Remove('section')
            Write-FixtureDefinition $item
            (Read-Definition $script:def).value -join '/' | Should -Be 'x/a,b'
        }
    }
}
