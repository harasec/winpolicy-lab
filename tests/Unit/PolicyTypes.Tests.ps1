Import-Module "$PSScriptRoot/../../src/WinPolicy/WinPolicy.psd1" -Force

InModuleScope WinPolicy {
    Describe 'Typed policy' {
        BeforeAll {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/PolicyFixture.ps1"
        }

        BeforeEach {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/Initialize-Fixture.ps1"
        }

        It 'checks typed policy records and effective values independently' {
            $item=@{id='v';description='value';ref='Lab 1';type='registry';key='K';name='V';kind='SZ';value='Text'}
            Write-FixtureDefinition $item
            $pol="$script:dir/Machine/registry.pol"
            $raw=@{Exists=$true;Kind='String';Value='Text'}
            $script:sim.registry.V=$raw
            foreach ($action in 'SZ:text','EXSZ:Text','SZ:Text') {
                Write-FixturePol $pol @('Computer','K','V',$action)
                $row=Test-LocalPolicy $script:def
                $row.Ref | Should -Be 'Lab 1'
                $row.InDesiredState | Should -Be ($action -ceq 'SZ:Text')
            }
            $row.PolicyValue | Should -BeExactly 'Text'
            $raw.Kind='ExpandString'
            (Test-LocalPolicy $script:def).InDesiredState | Should -BeFalse
            $item.kind='EXPAND_SZ'
            Write-FixtureDefinition $item
            Mock Read-RegistryPol { throw 'must not read pol' }
            $row=Test-LocalPolicy $script:def -Effective
            $row.InDesiredState | Should -BeTrue
            $row.PolicyValue | Should -BeNullOrEmpty
            $raw.Value='text'
            (Test-LocalPolicy $script:def -Effective).InDesiredState | Should -BeFalse
        }
        It 'checks inclusive ranges, alternatives and missing values' {
            $item=@{id='v';description='value';type='registry';key='K';name='V';kind='DWORD';value=2}
            $raw=@{Exists=$true;Kind='DWord';Value=1}
            $script:sim.registry.V=$raw
            foreach ($rule in @(@{min=1;max=3},@{oneOf=@(1,2,3)})) {
                $item.accept=$rule
                Write-FixtureDefinition $item
                foreach ($n in 0,1,2,3,4) {
                    $raw.Value=$n
                    (Test-LocalPolicy $script:def -Effective).InDesiredState | Should -Be ($n -in 1,2,3)
                }
                Write-FixturePol "$script:dir/Machine/registry.pol" @('Computer','K','V','DWORD:3')
                $raw.Value=1
                (Test-LocalPolicy $script:def).InDesiredState | Should -BeTrue
            }
            $item.kind='SZ'
            $item.value='New'
            $item.accept=@{not=@('Old','Other')}
            Write-FixtureDefinition $item
            $raw.Kind='String'
            $raw.Value='OLD'
            (Test-LocalPolicy $script:def -Effective).InDesiredState | Should -BeFalse
            $raw.Value='Allowed'
            (Test-LocalPolicy $script:def -Effective).InDesiredState | Should -BeTrue
            $script:sim.registry.Clear()
            (Test-LocalPolicy $script:def -Effective).InDesiredState | Should -BeFalse
        }
        It 'applies escaped strings and arrays and restores an earlier typed record' {
            $script:items=@(
                @{id='s';description='s';type='registry';key='K';name='\\*\NETLOGON';kind='SZ';value='C:\new'}
                @{id='e';description='e';type='registry';key='K';name='E';kind='EXPAND_SZ';value='%TEMP%\run'}
                @{id='m';description='m';type='registry';key='K';name='M';kind='MULTI_SZ';value=@('a\0','b')}
                @{id='z';description='z';type='registry';key='K';name='Z';kind='MULTI_SZ';value=@()}
            )
            Write-FixtureDefinition $script:items
            Write-FixturePol "$script:dir/Machine/registry.pol" @('Computer','K','E','EXSZ:original')
            $script:sim.registry.E=@{Exists=$true;Kind='ExpandString';Value='original'}
            $rows=@(Set-LocalPolicy $script:def @options)
            $rows.Count | Should -Be 4
            $script:sim.text | Should -Contain 'SZ:C:\\new'
            $script:sim.text | Should -Contain 'EXSZ:%TEMP%\\run'
            $script:sim.text | Should -Contain 'MULTISZ:a\\0\0b'
            $script:sim.text | Should -Contain 'MULTISZ:'
            $rows[2].PolicyValue -join ',' | Should -BeExactly 'a\0,b'
            $script:sim.registry.M.Value=@('B','A\0','a\0')
            (Test-LocalPolicy $script:def)[2].InDesiredState | Should -BeTrue
            $script:sim.registry.M.Value=@('b')
            (Test-LocalPolicy $script:def)[2].InDesiredState | Should -BeFalse
            Restore-LocalPolicy @options
            $script:sim.registry.E.Value | Should -Be 'original'
        }
        It 'requires absence in both sources with the last directive winning' {
            $script:items=@(@{id='v';description='v';type='registry';key='K';name='V';absent=$true})
            Write-FixtureDefinition $script:items
            (Test-LocalPolicy $script:def).InDesiredState | Should -BeTrue
            $pol="$script:dir/Machine/registry.pol"
            $set=@('Computer','K','V','DWORD:0')
            $delete=@('Computer','K','*','DELETEALLVALUES')
            Write-FixturePol $pol ($delete+$set)
            (Test-LocalPolicy $script:def).InDesiredState | Should -BeFalse
            Write-FixturePol $pol ($set+$delete)
            (Test-LocalPolicy $script:def).InDesiredState | Should -BeTrue
            $script:sim.registry.V=@{Exists=$true;Kind='DWord';Value=0}
            (Test-LocalPolicy $script:def).InDesiredState | Should -BeFalse
            (Set-LocalPolicy $script:def @options -WarningAction SilentlyContinue).InDesiredState | Should -BeTrue
            $script:sim.text | Should -Contain 'DELETE'
            Restore-LocalPolicy @options
            $script:sim.registry.ContainsKey('V') | Should -BeFalse
        }
        It 'evaluates all real loaded hives and reports distinct values' {
            Write-FixtureDefinition @{id='u';description='u';scope='user';type='registry';key='K';name='V';kind='DWORD';value=0}
            Mock Get-UserHiveName { 'S-1-5-18';'.DEFAULT';'S-1-5-21-1-2-3-4_Classes' }
            (Test-LocalPolicy $script:def -Effective -WarningVariable warn).InDesiredState | Should -BeFalse
            "$warn" | Should -Match 'hive'
            Should -Invoke Read-RawValue -Times 0
            Mock Get-UserHiveName { 'S-1-5-21-1-2-3-4';'S-1-12-1-5-6-7-8';'S-1-5-18' }
            $script:sim.hives=@{
                'S-1-5-21-1-2-3-4'=@{Exists=$true;Kind='DWord';Value=0}
                'S-1-12-1-5-6-7-8'=@{Exists=$true;Kind='DWord';Value=0}
            }
            $row=Test-LocalPolicy $script:def -Effective
            $row.InDesiredState | Should -BeTrue
            @($row.Actual).Count | Should -Be 1
            $script:sim.hives['S-1-12-1-5-6-7-8'].Value=2
            $row=Test-LocalPolicy $script:def -Effective
            $row.InDesiredState | Should -BeFalse
            $row.Actual -join ',' | Should -Be '0,2'
        }
        It 'keeps missing and array values distinct per user without flattening them' {
            $item=@{id='u';description='u';scope='user';type='registry';key='K';name='V';kind='MULTI_SZ';value=@('a','b')}
            Write-FixtureDefinition $item
            Mock Get-UserHiveName { 'S-1-5-21-1-2-3-4';'S-1-5-21-1-2-3-5' }
            $script:sim.hives=@{
                'S-1-5-21-1-2-3-4'=@{Exists=$true;Kind='MultiString';Value=@('a','b')}
                'S-1-5-21-1-2-3-5'=@{Exists=$false;Kind=$null;Value=$null}
            }
            $row=Test-LocalPolicy $script:def -Effective
            $row.InDesiredState | Should -BeFalse
            $row.Actual.Count | Should -Be 2
            $row.Actual[0] -join ',' | Should -Be 'a,b'
            $row.Actual[1] | Should -BeNullOrEmpty
            $script:sim.hives['S-1-5-21-1-2-3-5']=@{Exists=$true;Kind='MultiString';Value=@('B','A')}
            $row=Test-LocalPolicy $script:def -Effective
            $row.InDesiredState | Should -BeTrue
            $row.Actual.Count | Should -Be 1
        }
        It 'filters public operations and warns once for all skipped users' {
            $user=@{id='u1';description='u';scope='user';type='registry';key='K';name='V';kind='DWORD';value=0;profiles=@('A','B')}
            $other=$user.Clone()
            $other.id='u2'
            $other.name='V2'
            $machine=@{id='m';description='m';type='security';section='System Access';name='MinimumPasswordLength';value=9;profiles=@('A')}
            Write-FixtureDefinition @($user,$other,$machine,$script:items[0])
            (Test-LocalPolicy $script:def -Profile A -WarningVariable w).Id | Should -Be 'm'
            @($w).Count | Should -Be 1
            "$w" | Should -Match 'u1.*u2'
            Backup-LocalPolicy $script:def "$script:backup-manual" -Profile A -WarningVariable w
            @($w).Count | Should -Be 1
            (Read-Definition "$script:backup-manual/definition.json").id | Should -Be 'm'
            (Set-LocalPolicy $script:def @options -Profile A -WarningVariable w).Id | Should -Be 'm'
            @($w).Count | Should -Be 1
            (Read-Definition "$script:backup/definition.json").id | Should -Be 'm'
            { Test-LocalPolicy $script:def -Profile B -WarningAction SilentlyContinue } | Should -Throw
            { Backup-LocalPolicy $script:def "$script:backup-B" -Profile B -WarningAction SilentlyContinue } | Should -Throw
            { Set-LocalPolicy $script:def @options -Profile B -WarningAction SilentlyContinue } | Should -Throw
        }
        It 'formats Registry Values by storage and template kinds' {
            $base=@{description='test';type='security';section='Registry Values';key='K'}
            Write-FixtureDefinition @(
                ($base+@{id='a';name='A';kind='SZ';value='hi'})
                ($base+@{id='b';name='B';kind='EXPAND_SZ';value='%TEMP%'})
                ($base+@{id='c';name='C';kind='MULTI_SZ';value=@('a;b','c')})
                ($base+@{id='d';name='D';kind='MULTI_SZ';value=@()})
                ($base+@{id='e';name='E';kind='SZ';templateKind='MULTI_SZ';value='Hi, there'})
            )
            $inf=@(Get-SecurityTemplate @(Read-Definition $script:def))
            $inf | Should -Contain 'MACHINE\K\A=1,"hi"'
            $inf | Should -Contain 'MACHINE\K\B=2,"%TEMP%"'
            $inf | Should -Contain 'MACHINE\K\C=7,"a;b",c'
            $inf | Should -Contain 'MACHINE\K\D=7,'
            $inf | Should -Contain 'MACHINE\K\E=7,"Hi, there"'
        }
        It 'resolves accounts, retains unknown names and treats missing rights as empty' {
            Mock Resolve-AccountSid { if ($Name -eq 'Local') { 'S-1-1-0' } else { throw 'unknown' } }
            $r=@{id='r';description='r';type='right';name='SeNetworkLogonRight';value=@('S-1-1-0','S-1-5-32-546')}
            Write-FixtureDefinition $r
            $script:sim.rights[$r.name]='*S-1-5-32-546, Local'
            (Test-LocalPolicy $script:def).InDesiredState | Should -BeTrue
            $script:sim.rights[$r.name]+=',Missing'
            $row=Test-LocalPolicy $script:def
            $row.Actual | Should -Contain 'Missing'
            $row.InDesiredState | Should -BeFalse
            $script:sim.rights.Clear()
            (Test-LocalPolicy $script:def).InDesiredState | Should -BeFalse
            $r.value=@()
            Write-FixtureDefinition $r
            (Test-LocalPolicy $script:def).InDesiredState | Should -BeTrue
        }
        It 'merges rights and audit bits and verifies quoted strings and rights on restore' {
            $audit=$script:items[7]
            $audit | Add-Member NoteProperty accept @{include=$true}
            $script:sim.audit[$audit.guid]=2
            $script:sim.rights.SeDenyNetworkLogonRight='*S-1-5-32-551'
            $script:sim.rights.SeTcbPrivilege='*S-1-1-0'
            Write-FixtureDefinition @(
                $audit
                @{id='g';description='g';type='security';section='System Access';name='NewGuestName';value='LabGuest'}
                @{id='r';description='r';type='right';name='SeDenyNetworkLogonRight';value=@('S-1-5-32-546');accept=@{include=$true}}
                @{id='n';description='n';type='right';name='SeTcbPrivilege';value=@()}
                @{id='b';description='b';type='right';name='SeDenyBatchLogonRight';value=@('S-1-5-32-546')}
            )
            $rows=@(Set-LocalPolicy $script:def @options)
            $rows[0].Actual | Should -Be 3
            $rows[1].Actual | Should -BeExactly 'LabGuest'
            $rows[2].Actual | Should -Contain 'S-1-5-32-551'
            $rows[2].Actual | Should -Contain 'S-1-5-32-546'
            $script:sim.inf | Should -Contain '[Privilege Rights]'
            $script:sim.inf | Should -Contain 'SeTcbPrivilege ='
            Restore-LocalPolicy @options
            $script:sim.guest | Should -BeExactly 'Guest'
            $script:sim.rights.SeTcbPrivilege | Should -Be '*S-1-1-0'
            $script:sim.rights.SeDenyNetworkLogonRight | Should -Be '*S-1-5-32-551'
            $script:sim.inf | Should -Contain 'SeDenyBatchLogonRight ='
            $script:sim.audit[$audit.guid] | Should -Be 2
            $script:sim.guest='guest'
            $script:sim.rights.SeDenyBatchLogonRight='*S-1-1-0'
            Mock Invoke-Native {} -ParameterFilter { $Arguments[0] -eq '/s' }
            { Restore-LocalPolicy @options -Force } | Should -Throw '*NewGuestName*SeDenyBatchLogonRight*'
        }
        It 'restores an omitted right with only an empty assignment in the template' {
            Write-FixtureDefinition @{id='b';description='b';type='right';name='SeDenyBatchLogonRight';value=@('S-1-5-32-546')}
            (Set-LocalPolicy $script:def @options).InDesiredState | Should -BeTrue
            $script:sim.inf | Should -Contain 'SeDenyBatchLogonRight = *S-1-5-32-546'
            Restore-LocalPolicy @options
            $script:sim.inf | Should -Contain 'SeDenyBatchLogonRight ='
            (Test-LocalPolicy $script:def).Actual | Should -BeNullOrEmpty
        }
        It 'checks one-sided bounds, alternative sets and typed System Access values' {
            $item=@{id='s';description='s';type='security';section='System Access';name='MinimumPasswordLength';value=8}
            foreach ($bound in @(@{min=8},@{min=0;max=8})) {
                $item.accept=$bound
                Write-FixtureDefinition $item
                (Test-LocalPolicy $script:def).InDesiredState | Should -BeTrue
                $script:sim.minimum='"8"'
                (Test-LocalPolicy $script:def).InDesiredState | Should -BeFalse
                $script:sim.minimum=8
            }
            $right=@{id='r';description='r';type='right';name='SeTcbPrivilege';value=@();accept=@{oneOf=@(@(),@('S-1-1-0'))}}
            Write-FixtureDefinition $right
            (Test-LocalPolicy $script:def).InDesiredState | Should -BeTrue
            $script:sim.rights.SeTcbPrivilege='*S-1-1-0'
            (Test-LocalPolicy $script:def).InDesiredState | Should -BeTrue
            $script:sim.rights.SeTcbPrivilege='*S-1-5-18'
            (Test-LocalPolicy $script:def).InDesiredState | Should -BeFalse
        }
        It 'checks storage type and restores the original INF line or raw value' {
            $base=@{description='test';type='security';section='Registry Values';key='K'}
            Write-FixtureDefinition @(
                ($base+@{id='a';name='Message';kind='SZ';templateKind='MULTI_SZ';value='New'})
                ($base+@{id='b';name='Labels';kind='MULTI_SZ';value=@('one','two')})
            )
            $script:sim.registry.Message=@{Exists=$true;Kind='String';Value='Saved'}
            $script:sim.registry.Labels=@{Exists=$true;Kind='MultiString';Value=@('old')}
            $script:sim.message='Saved'
            Mock Get-FixtureInf {
                '[Privilege Rights]'
                'SeChangeNotifyPrivilege = *S-1-1-0'
                '[Registry Values]'
                "MACHINE\K\Message=7,$($script:sim.message)"
            }
            Mock Invoke-Native {
                $lines=Get-Content -LiteralPath $Arguments[1] -Encoding Unicode
                foreach ($line in $lines) {
                    if ($line -match '^MACHINE\\K\\Message=7,(.+)$') {
                        $script:sim.message=$Matches[1]
                        # Windows adds a terminator to strings written with template type 7.
                        $script:sim.registry.Message.Value=$Matches[1]+"`0"
                    }
                    if ($line -eq 'MACHINE\K\Labels=7,one,two') { $script:sim.registry.Labels.Value=@('two','one') }
                }
            } -ParameterFilter { $Arguments[0] -eq '/s' }
            @(Set-LocalPolicy $script:def @options).Count | Should -Be 2
            $script:sim.registry.Message.Kind='ExpandString'
            (Test-LocalPolicy $script:def)[0].InDesiredState | Should -BeFalse
            $script:sim.registry.Message.Kind='String'
            Restore-LocalPolicy @options
            $script:sim.registry.Message.Value | Should -BeExactly 'Saved'
            $script:sim.registry.Labels.Value -join ',' | Should -BeExactly 'old'
            Should -Invoke Write-RawValue -Exactly -Times 1 -ParameterFilter { $Item.name -eq 'Labels' }
        }
        It 'refuses to restore a user item as a machine setting' {
            Write-FixtureDefinition @($script:items[0])
            Backup-LocalPolicy $script:def $script:backup
            $path="$script:backup/definition.json"
            $item=Read-Definition $path
            $item | Add-Member NoteProperty scope user
            ConvertTo-Json -InputObject @($item) | Set-Content $path -Encoding UTF8
            { Restore-LocalPolicy @options } | Should -Throw '*user*'
            Should -Invoke Write-RawValue -Times 0
            $script:sim.calls.Count | Should -Be 0
        }
        It 'interprets live and policy DWORDs as unsigned while retaining signed backups' {
            $item=@{id='v';type='registry';description='v';key='K';name='V';kind='DWORD';value=1;accept=@{max=5}}
            Write-FixtureDefinition $item
            $raw=@{Exists=$true;Kind='DWord';Value=-1}
            $script:sim.registry.V=$raw
            $row=Test-LocalPolicy $script:def -Effective
            $row.Actual | Should -Be 4294967295
            $row.InDesiredState | Should -BeFalse
            $raw.Value=1
            $pol="$script:dir/Machine/registry.pol"
            Write-FixturePol $pol @('Computer','K','V','DWORD:4294967295')
            $row=Test-LocalPolicy $script:def
            $row.PolicyValue | Should -Be 4294967295
            $row.InDesiredState | Should -BeFalse
            Remove-Item -LiteralPath $pol
            $raw.Value=-1
            Set-LocalPolicy $script:def @options
            (Import-Clixml "$script:backup/state.xml").Raw.v.Value | Should -Be -1
            Restore-LocalPolicy @options
            $script:sim.registry.V.Value | Should -Be -1
        }
        It 'uses unsigned values for security and loaded users too' {
            $base=@{description='value';key='K';name='V';kind='DWORD';value=1;accept=@{max=5}}
            Write-FixtureDefinition @(
                ($base+@{type='registry';scope='user';id='u'})
                ($base+@{type='security';section='Registry Values';id='m'})
            )
            Mock Get-UserHiveName { 'S-1-5-21-1-2-3-4' }
            $raw=@{Exists=$true;Kind='DWord';Value=[int]::MinValue}
            $script:sim.hives=@{'S-1-5-21-1-2-3-4'=$raw}
            $script:sim.registry.V=$raw
            $rows=@(Test-LocalPolicy $script:def -Effective)
            $rows[0].Actual[0] | Should -Be 2147483648
            $rows[1].Actual | Should -Be 2147483648
            $rows.Status -join ',' | Should -Be 'NonCompliant,NonCompliant'
        }
        It 'treats either representation of an empty MultiString as empty even on restore' {
            Write-FixtureDefinition @{id='v';description='v';type='registry';key='K';name='V';kind='MULTI_SZ';value=@()}
            $raw=@{Exists=$true;Kind='MultiString';Value=@('')}
            $script:sim.registry.V=$raw
            Write-FixturePol "$script:dir/Machine/registry.pol" @('Computer','K','V','MULTISZ:')
            $row=Test-LocalPolicy $script:def
            $row.InDesiredState | Should -BeTrue
            $row.Actual.Count | Should -Be 0
            $empty=@{Exists=$true;Kind='MultiString';Value=@()}
            Test-RawEquality $empty $raw | Should -BeTrue
            Test-RawEquality $raw $empty | Should -BeTrue
            $raw.Value=@('','x')
            Test-RawEquality $raw $empty | Should -BeFalse
            (Test-LocalPolicy $script:def).InDesiredState | Should -BeFalse
        }
        It 'ignores trailing terminators in strings without treating a blank message as set' {
            $item=@{
                id='m'; description='m'; type='security'; section='Registry Values'; key='K'; name='Message'
                kind='SZ'; templateKind='MULTI_SZ'; value='Notice'; accept=@{not=@('')}
            }
            Write-FixtureDefinition $item
            foreach ($blank in '',"`0","`0`0") {
                $script:sim.registry.Message=@{Exists=$true;Kind='String';Value=$blank}
                $row=Test-LocalPolicy $script:def
                $row.Status | Should -Be 'NonCompliant'
                $row.Actual.Length | Should -Be 0
            }
            $item.Remove('accept')
            Write-FixtureDefinition $item
            $raw=@{Exists=$true;Kind='String';Value="Notice`0"}
            $script:sim.registry.Message=$raw
            $row=Test-LocalPolicy $script:def
            $row.Status | Should -Be 'Compliant'
            $row.Actual.Length | Should -Be 6
            $raw.Value.Length | Should -Be 7
            $raw.Value="Not`0ice"
            (Test-LocalPolicy $script:def).Status | Should -Be 'NonCompliant'
        }
        It 'fails closed on missing or empty rights and rejects damaged rights backups' {
            Write-FixtureDefinition @{id='r';description='r';type='right';name='SeTcbPrivilege';value=@()}
            Backup-LocalPolicy $script:def $script:backup
            Mock Get-FixtureInf { $script:sim.badExport }
            foreach ($inf in '[System Access]',"[Privilege Rights]`r`n; no rows",
                "[Privilege Rights]`r`nSeTcbPrivilege =", "[Privilege Rights]`r`nBogus = x") {
                $script:sim.badExport=$inf
                { Test-LocalPolicy $script:def } | Should -Throw '*Privilege Rights*'
                { Set-LocalPolicy $script:def @options } | Should -Throw '*Privilege Rights*'
                Set-Content "$script:backup/security.inf" $inf -Encoding Unicode
                { Restore-LocalPolicy @options } | Should -Throw '*Privilege Rights*'
                $script:sim.calls.Count | Should -Be 0
            }
        }
        It 'restores a baseline snapshot without a rights section' {
            Set-LocalPolicy $script:def @options
            $path="$script:backup/security.inf"
            $old=(Get-Content $path -Encoding Unicode) -notmatch 'Privilege Rights|NewGuestName|SeChangeNotifyPrivilege'
            Set-Content $path $old -Encoding Unicode
            Restore-LocalPolicy @options
            $script:sim.minimum | Should -Be 8
        }
    }
}
