Import-Module "$PSScriptRoot/../../src/WinPolicy/WinPolicy.psd1" -Force

InModuleScope WinPolicy {
    Describe 'Definition schema' {
        BeforeAll {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/PolicyFixture.ps1"
            $script:def = Join-Path $TestDrive 'items.json'
        }
        BeforeEach {
            $reg = @{id='a';description='test';type='registry';key='K';name='V';kind='DWORD';value=2;profiles=@('A')}
            $right = @{id='r';description='test';type='right';name='SeNetworkLogonRight';value=@('S-1-1-0')}
            $system = @{id='s';description='test';type='security';section='System Access';name='NewGuestName';value='Test'}
        }
        It 'validates every definition and id before filtering, then checks targets' {
            $other = $reg.Clone()
            $other.id='b'
            $other.profiles=@('B','C')
            $other.value=3
            $other.ref=$reg.ref='Example 1.2-a_b'
            Write-FixtureDefinition @($reg,$other,$right)
            { Read-Definition $script:def } | Should -Throw '*-Profile*'
            { Read-Definition $script:def -Profile A,B } | Should -Throw '*Duplicate target*'
            { Read-Definition $script:def -Profile A,Unknown } | Should -Throw '*Unknown*'
            $selected = @(Read-Definition $script:def -Profile b,C)
            $selected.Count | Should -Be 1
            $selected[0].value | Should -Be 3
            $other.scope='user'
            Write-FixtureDefinition @($reg,$other)
            @(Read-Definition $script:def).Count | Should -Be 2
            $other.id='A'
            Write-FixtureDefinition @($reg,$other)
            { Read-Definition $script:def -Profile A } | Should -Throw '*Duplicate*'
            $other.id='b'
            $other.proflie='bad'
            Write-FixtureDefinition @($reg,$other)
            { Read-Definition $script:def -Profile A } | Should -Throw
        }
        It 'allows broad registry names and separates key and value boundaries' {
            $reg.name='Child\{A-B},x=y'
            $other=$reg.Clone()
            $other.key='K\Child'
            $other.name='{A-B},x=y'
            $other.id='b'
            Write-FixtureDefinition @($reg,$other)
            @(Read-Definition $script:def).Count | Should -Be 2
            $other.type='security'
            $other.section='Registry Values'
            Write-FixtureDefinition $other
            { Read-Definition $script:def } | Should -Throw
        }
        It 'accepts GUIDs, localized and punctuation-rich registry keys but keeps INF keys restricted' {
            foreach ($key in @(
                'Software\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}'
                'Software\Classes\.ext\Name+1@host#2!&$%[3],x=y'
                ('Software\' + [char]0x65e5)
            )) {
                $reg.key=$key
                Write-FixtureDefinition $reg
                (Read-Definition $script:def).key | Should -BeExactly $key
                $inf=$reg.Clone()
                $inf.type='security'
                $inf.section='Registry Values'
                Write-FixtureDefinition $inf
                { Read-Definition $script:def } | Should -Throw
            }
            foreach ($key in '',"K`r","K`nA","K`0X",'K\ child','K \child','K\..',';comment') {
                $reg.key=$key
                Write-FixtureDefinition $reg
                { Read-Definition $script:def } | Should -Throw
            }
        }
        It 'rejects malformed metadata, types, names and section-specific fields' {
            foreach ($patch in @(
                @{ref=''},@{ref=' bad'},@{ref="a`n"},@{ref=1},@{scope='other'},@{scope=$null},
                @{profiles='A'},@{profiles=@()},@{profiles=@('A','a')},@{profiles=@('a b')},@{profiles=@(1)},
                @{templateKind='MULTI_SZ'},@{absent=$true},@{absent=1},@{name=''},@{name='**del.a'},
                @{name="x`0"},@{name="x`r"},@{key='K\\V'},@{key='K\'},@{key='\V'},@{section='System Access'},
                @{kind='binary'},@{value=-1},@{value=2147483648},@{value=1.5},@{value=$true},@{value=$null},
                @{kind='SZ'},@{kind='SZ';value="a`n"},@{kind='EXPAND_SZ';value="`0"},
                @{kind='MULTI_SZ';value='a'},@{kind='MULTI_SZ';value=@('')},@{kind='MULTI_SZ';value=@(1)},
                @{kind='MULTI_SZ';value=@("x`0")},@{kind='MULTI_SZ';value=@("x`r")}
            )) {
                $bad=$reg.Clone()
                foreach ($field in $patch.Keys) { $bad[$field]=$patch[$field] }
                Write-FixtureDefinition $bad
                { Read-Definition $script:def } | Should -Throw -Because (ConvertTo-Json $patch -Compress)
            }
        }
        It 'requires absence to stand alone and restricts templateKind to stored SZ' {
            $reg.Remove('kind')
            $reg.Remove('value')
            $reg.absent=$true
            foreach ($field in 'kind','value','accept') {
                $bad=$reg.Clone()
                $bad[$field]=$null
                Write-FixtureDefinition $bad
                { Read-Definition $script:def } | Should -Throw
            }
            $reg.type='security'
            $reg.section='Registry Values'
            Write-FixtureDefinition $reg
            { Read-Definition $script:def } | Should -Throw
            $reg.Remove('absent')
            $reg.value='sample'
            foreach ($kind in 'EXPAND_SZ','SZ') {
                $reg.kind=$kind
                $reg.templateKind=$kind
                Write-FixtureDefinition $reg
                { Read-Definition $script:def } | Should -Throw
            }
        }
        It 'rejects invalid System Access strings and user scope on security items' {
            foreach ($value in '','a"b',"a`r","a`n","a`0",$true) {
                $system.value=$value
                Write-FixtureDefinition $system
                { Read-Definition $script:def } | Should -Throw
            }
            $system.value='Alias'
            $system.scope='user'
            Write-FixtureDefinition $system
            { Read-Definition $script:def } | Should -Throw
        }
        It 'rejects unknown rights and invalid SID lists' {
            foreach ($patch in @(
                @{name='SeTypoPrivilege';value=@()},@{value='S-1-1-0'},@{value=@('S-1-2')},
                @{value=@('*S-1-1-0')},@{value=@('S-1-1-0','S-1-1-0')},@{value=@(1)},@{scope='user'}
            )) {
                $bad=$right.Clone()
                foreach ($field in $patch.Keys) { $bad[$field]=$patch[$field] }
                Write-FixtureDefinition $bad
                { Read-Definition $script:def } | Should -Throw
            }
        }
        It 'requires one compatible acceptance rule satisfied by the target' {
            foreach ($rule in @(
                $null,@{},@{mn=1},@{min='1'},@{max=$null},@{min=3;max=1},@{min=3},@{max=1},
                @{oneOf=@(1)},@{oneOf=2},@{oneOf=@(2,'2')},@{min=1;oneOf=@(2)},@{include=$true},@{not=@('x')}
            )) {
                $reg.accept=$rule
                Write-FixtureDefinition $reg
                { Read-Definition $script:def } | Should -Throw
            }
            foreach ($rule in @(@{min=1},@{not=@('TEST')},@{not='a'},@{not=@(1)},@{oneOf=@('test')})) {
                $system.accept=$rule
                Write-FixtureDefinition $system
                { Read-Definition $script:def } | Should -Throw
            }
            foreach ($rule in @(@{include=1},@{include=$false},@{oneOf=@('S-1-1-0')})) {
                $right.accept=$rule
                Write-FixtureDefinition $right
                { Read-Definition $script:def } | Should -Throw
            }
        }
        It 'accepts oneOf for arrays as sets' {
            $reg.kind='MULTI_SZ'
            $reg.value=@('one','two')
            $reg.accept=@{oneOf=@(@('TWO','One'),@())}
            Write-FixtureDefinition $reg
            (Read-Definition $script:def).accept.oneOf.Count | Should -Be 2
        }
    }
}
