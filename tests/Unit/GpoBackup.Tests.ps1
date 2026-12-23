Import-Module "$PSScriptRoot/../../src/WinPolicy/WinPolicy.psd1" -Force

InModuleScope WinPolicy {
    Describe 'GPO backup' {
        BeforeAll {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/PolicyFixture.ps1"
            $root = "$((Get-Module WinPolicy).ModuleBase)/../.."
            $types = "$root/tests/Integration/types.json"
            function Read-BackupXml($Backup) {
                [xml][IO.File]::ReadAllText((Join-Path $Backup.Path "$($Backup.Id)/Backup.xml"))
            }
            function Get-BackupFile($Backup) {
                $base = (Get-Item -LiteralPath (Join-Path $Backup.Path $Backup.Id)).FullName
                Get-ChildItem -LiteralPath $base -Recurse -File |
                    ForEach-Object { $_.FullName.Substring($base.Length + 1).Replace('\','/') } | Sort-Object
            }
            $machine = 'DomainSysvol/GPO/Machine'
        }

        BeforeEach {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/Initialize-Fixture.ps1"
            $out = Join-Path $script:dir 'gpo'
            $flag = @{id='flag';ref='7.1';description='Flag';type='registry';key='Software\Policies\Lab';name='Flag';kind='DWORD';value=1}
            $user = @{id='user';ref='8.1';description='User';type='registry';scope='user';key='Software\Lab';name='Text';kind='SZ';value='A'}
        }

        It 'writes every policy type so that the existing readers return the definition' {
            $items = @(Read-Definition $types)
            $backup = Export-GpoBackup $types $out 'Sample policy'
            $backup.Name | Should -BeExactly 'Sample policy'
            $backup.Count | Should -Be $items.Count
            $base = Join-Path $out "$($backup.Id)/$machine"
            $records = @(Read-RegistryPol "$base/registry.pol")
            foreach ($item in $items | Where-Object type -eq registry) {
                Test-RegistryState $item (ConvertTo-RegistryObservation (Get-PolicyState $records $item)) |
                    Should -BeTrue -Because $item.id
            }
            $deleted = $records | Where-Object Name -eq '**del.Obsolete'
            "$($deleted.Type) $([BitConverter]::ToString($deleted.Data))" | Should -Be '1 20-00-00-00'
            $inf = "$base/microsoft/windows nt/SecEdit/GptTmpl.inf"
            [BitConverter]::ToString([IO.File]::ReadAllBytes($inf)[0..1]) | Should -Be 'FF-FE'
            $lines = @(Get-Content -LiteralPath $inf -Encoding Unicode)
            $lines | Should -Contain 'SeTcbPrivilege ='
            # A GPO replaces the whole assignment, so nothing from this computer may leak in.
            $lines | Should -Contain 'SeDenyServiceLogonRight = *S-1-5-32-546'
            $lines | Should -Contain 'NewGuestName = "WinPolicyLabGuest"'
            foreach ($item in $items | Where-Object section -eq 'Registry Values') {
                $lines | Should -Contain "MACHINE\$($item.key)\$($item.name)=$(ConvertTo-InfValue $item)"
            }
            @($lines -match '^MACHINE\\').Count | Should -Be @($items | Where-Object section -eq 'Registry Values').Count
        }
        It 'writes plain UTF-8 audit rows that identify each subcategory by GUID' {
            $items = @(Read-Definition "$root/policies/baseline.json" | Where-Object type -eq audit)
            $items[0].description = 'Logon, "all" ' + [char]0x65e5
            $items[1].description = [string][char]0x65e5
            Write-FixtureDefinition $items
            $backup = Export-GpoBackup $script:def $out 'Audit'
            $path = Join-Path $out "$($backup.Id)/$machine/microsoft/windows nt/Audit/audit.csv"
            $bytes = [IO.File]::ReadAllBytes($path)
            @($bytes | Where-Object { $_ -gt 126 }).Count | Should -Be 0
            $lines = [IO.File]::ReadAllLines($path)
            $lines[0] | Should -BeExactly ('Machine Name,Policy Target,Subcategory,Subcategory GUID,' +
                'Inclusion Setting,Exclusion Setting,Setting Value')
            $lines[1] | Should -BeLike ',System,Logon*all*,{*}*'
            $lines[2].Split(',')[2] | Should -BeExactly $items[1].id
            foreach ($line in $lines) { $line.Split(',').Count | Should -Be 7 }
            $labels = @('No Auditing','Success','Failure','Success and Failure')
            foreach ($i in 0..($items.Count - 1)) {
                $fields = $lines[$i + 1].Split(',')
                "$($fields[4])/$($fields[5])/$($fields[6])" | Should -BeExactly "$($labels[$items[$i].value])//$($items[$i].value)"
            }
            $map = Read-AuditMap $path
            foreach ($item in $items) { $map[$item.guid] | Should -Be $item.value }
        }
        It 'describes only the files and extensions that the settings need' -ForEach @(
            @{Include='7.1'; Files='DomainSysvol/GPO/Machine/registry.pol'
                MachineList='[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]'; UserList=''}
            @{Include='8.1'; Files='DomainSysvol/GPO/User/registry.pol'
                MachineList=''; UserList='[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F73-3407-48AE-BA88-E8213C6761F1}]'}
            @{Include='9.1'; Files='DomainSysvol/GPO/Machine/microsoft/windows nt/SecEdit/GptTmpl.inf'
                MachineList='[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'; UserList=''}
        ) {
            $limit = @{id='limit';ref='9.1';description='Limit';type='security';section='System Access';name='MinimumPasswordLength';value=14}
            Write-FixtureDefinition @($flag,$user,$limit)
            $backup = Export-GpoBackup $script:def $out 'One part' -Include $Include
            @(Get-BackupFile $backup) -join '|' | Should -Be (@('Backup.xml','bkupInfo.xml',$Files) -join '|')
            $xml = Read-BackupXml $backup
            $core = $xml.GroupPolicyBackupScheme.GroupPolicyObject.GroupPolicyCoreSettings
            # The elements stay in place even when a side has no extension.
            foreach ($side in 'Machine','User') {
                @($core.ChildNodes | Where-Object LocalName -eq "${side}ExtensionGuids").Count | Should -Be 1
            }
            "$($core.MachineExtensionGuids.InnerText)" | Should -Be $MachineList
            "$($core.UserExtensionGuids.InnerText)" | Should -Be $UserList
            $listed = @($xml.GetElementsByTagName('FSObjectFile') | ForEach-Object { $_.GetAttribute('bkp:Location') } | Where-Object { $_ })
            $listed.Replace('\','/') -join '|' | Should -Be $Files
        }
        It 'lists extensions in ascending order, including one that a setting asks for' {
            $flag.clientExtension = '{7933f41e-56f8-41d6-a31c-4148a711ee93}'
            $audit = $script:items | Where-Object type -eq audit | Select-Object -First 1
            $right = @{id='right';description='Right';type='right';name='SeTcbPrivilege';value=@()}
            Write-FixtureDefinition @($audit,$right,$flag,$user)
            $xml = Read-BackupXml (Export-GpoBackup $script:def $out 'All')
            $core = $xml.GroupPolicyBackupScheme.GroupPolicyObject.GroupPolicyCoreSettings
            $first = @([regex]::Matches($core.MachineExtensionGuids.InnerText,'\[(\{[^}]+\})') | ForEach-Object { $_.Groups[1].Value })
            $first -join '|' | Should -BeExactly ('{35378EAC-683F-11D2-A89A-00C04FBBCFA2}|{7933F41E-56F8-41D6-A31C-4148A711EE93}|' +
                '{827D319E-6EAC-11D2-A4EA-00C04F79F83A}|{F3CCC681-B74C-4060-9F26-CD84525DCA2A}')
            $core.UserExtensionGuids.InnerText | Should -Not -BeLike '*7933F41E*'
            foreach ($node in $xml.SelectNodes('//*')) {
                $location = $node.GetAttribute('bkp:Location')
                if ($location) { $location.Replace('\','/') | Should -BeLike 'DomainSysvol/GPO/*' }
            }
        }
        It 'describes a GPO with every type exactly as Windows lays it out' {
            $audit = $script:items | Where-Object type -eq audit | Select-Object -First 1
            $right = @{id='right';description='Right';type='right';name='SeTcbPrivilege';value=@()}
            Write-FixtureDefinition @($audit,$right,$flag,$user)
            $xml = Read-BackupXml (Export-GpoBackup $script:def $out 'All')
            $scheme = $xml.GroupPolicyBackupScheme
            "$($scheme.GetAttribute('bkp:version')) $($scheme.GetAttribute('bkp:type'))" | Should -BeExactly '2.0 GroupPolicyBackupTemplate'
            $core = $scheme.GroupPolicyObject.GroupPolicyCoreSettings
            foreach ($name in 'UserVersionNumber','MachineVersionNumber') { $core.$name.InnerText | Should -Be '65537' }
            $source = '\\dc01.contoso.test\sysvol\contoso.test\Policies\' + $core.ID.InnerText
            $actual = foreach ($group in $scheme.GroupPolicyObject.GroupPolicyExtension) {
                foreach ($node in $group.ChildNodes | Where-Object NodeType -eq Element) {
                    $path = $node.GetAttribute('bkp:Path')
                    $expanded = $path.Replace('%GPO_MACH_FSPATH%',"$source\Machine").Replace('%GPO_USER_FSPATH%',"$source\User")
                    $node.GetAttribute('bkp:SourceExpandedPath') | Should -BeExactly $expanded.Replace('%GPO_FSPATH%',$source)
                    ($group.GetAttribute('bkp:DescName'),$node.LocalName,$path,$node.GetAttribute('bkp:Location'),
                        $node.GetAttribute('bkp:ReEvaluateFunction')) -join '|'
                }
            }
            $nt = 'microsoft\windows nt'
            $expected = @(
                'Registry|FSObjectFile|%GPO_MACH_FSPATH%\registry.pol|DomainSysvol\GPO\Machine\registry.pol|'
                'Registry|FSObjectFile|%GPO_USER_FSPATH%\registry.pol|DomainSysvol\GPO\User\registry.pol|'
                'Registry|FSObjectFile|%GPO_FSPATH%\Adm\*.*||'
                "Security|FSObjectFile|%GPO_MACH_FSPATH%\$nt\SecEdit\GptTmpl.inf|DomainSysvol\GPO\Machine\$nt\SecEdit\GptTmpl.inf|SecurityValidateSettings"
                foreach ($path in 'microsoft',$nt,"$nt\SecEdit","$nt\Audit") {
                    "Unknown Extension|FSObjectDir|%GPO_MACH_FSPATH%\$path|DomainSysvol\GPO\Machine\$path|"
                }
                "Unknown Extension|FSObjectFile|%GPO_MACH_FSPATH%\$nt\Audit\audit.csv|DomainSysvol\GPO\Machine\$nt\Audit\audit.csv|"
            )
            $actual -join "`n" | Should -BeExactly ($expected -join "`n")
        }
        It 'writes a security descriptor whose sizes and counts agree' {
            Write-FixtureDefinition @($flag)
            $core = (Read-BackupXml (Export-GpoBackup $script:def $out 'A')).GroupPolicyBackupScheme.GroupPolicyObject.GroupPolicyCoreSettings
            $bytes = [byte[]]($core.SecurityDescriptor.Split(' ') | ForEach-Object { [Convert]::ToByte($_,16) })
            $acl = [BitConverter]::ToInt32($bytes,16)
            $acl + [BitConverter]::ToUInt16($bytes,$acl + 2) | Should -Be $bytes.Length
            $position = $acl + 8
            $count = 0
            while ($position -lt $bytes.Length) { $position += [BitConverter]::ToUInt16($bytes,$position + 2); $count++ }
            $position | Should -Be $bytes.Length
            $count | Should -Be ([BitConverter]::ToUInt16($bytes,$acl + 4))
        }
        It 'uses one identity per backup and keeps the display name exact' {
            Write-FixtureDefinition @($flag)
            $name = 'A & B <' + [char]0x65e5 + '> "1"'
            $first = Export-GpoBackup $script:def $out $name
            $second = Export-GpoBackup $script:def $out $name
            $first.Id | Should -Not -Be $second.Id
            $first.Path | Should -Be $second.Path
            $info = [xml][IO.File]::ReadAllText((Join-Path $out "$($first.Id)/bkupInfo.xml"))
            $info.BackupInst.ID.InnerText | Should -Be $first.Id
            $info.BackupInst.GPODisplayName.InnerText | Should -BeExactly $name
            $core = (Read-BackupXml $first).GroupPolicyBackupScheme.GroupPolicyObject.GroupPolicyCoreSettings
            $core.DisplayName.InnerText | Should -BeExactly $name
            $core.ID.InnerText | Should -Be $info.BackupInst.GPOGuid.InnerText
        }
        It 'stops before writing for <Case>' -ForEach @(
            @{Case='an empty name'; Name=' '; Value=1; Expected='*name*'}
            @{Case='a line break in the name'; Name="A`nB"; Value=1; Expected='*name*'}
            @{Case='a CDATA terminator in the name'; Name='A]]>B'; Value=1; Expected='*name*'}
            @{Case='an invalid definition'; Name='A'; Value='x'; Expected='*flag*'}
        ) {
            $flag.value = $Value
            Write-FixtureDefinition @($flag)
            { Export-GpoBackup $script:def $out $Name } | Should -Throw $Expected
            Test-Path -LiteralPath $out | Should -BeFalse
        }
        It 'refuses rights that would lock administrators out' {
            Write-FixtureDefinition @(@{id='logon';description='Logon';type='right';name='SeInteractiveLogonRight';value=@('S-1-5-32-545')})
            { Export-GpoBackup $script:def $out 'A' } | Should -Throw '*logon*'
            Test-Path -LiteralPath $out | Should -BeFalse
        }
        It 'writes nothing with WhatIf and needs neither elevation nor policy tools' {
            $script:sim.admin = $false
            Write-FixtureDefinition @($flag)
            Export-GpoBackup $script:def $out 'A' -WhatIf | Should -BeNullOrEmpty
            Test-Path -LiteralPath $out | Should -BeFalse
            (Export-GpoBackup $script:def $out 'A').Count | Should -Be 1
            Should -Invoke Invoke-Native -Times 0
        }
        It 'applies the item selection and leaves exceptions out' {
            $other = $flag + @{}
            $other.id = 'other'; $other.ref = '7.2'; $other.name = 'Other'
            Write-FixtureDefinition @($flag,$other,$user)
            $skip = Join-Path $script:dir 'skip.json'
            '[{"id":"other","reason":"Lab only"}]' | Set-Content $skip -Encoding UTF8
            $backup = Export-GpoBackup $script:def $out 'A' -Exclude '8' -ExceptionPath $skip
            $backup.Count | Should -Be 1
            @(Read-RegistryPol (Join-Path $out "$($backup.Id)/$machine/registry.pol")).Name | Should -Be 'Flag'
        }
        It 'accepts clientExtension only as a GUID on registry items' {
            foreach ($value in 'x','',1,'7933F41E-56F8-41D6-A31C-4148A711EE93','{827d319e-6eac-11d2-a4ea-00c04f79f83a}',
                '{F3CCC681-B74C-4060-9F26-CD84525DCA2A}') {
                $flag.clientExtension = $value
                Write-FixtureDefinition @($flag)
                { Read-Definition $script:def } | Should -Throw '*clientExtension*'
            }
            Write-FixtureDefinition @(@{id='right';description='Right';type='right';name='SeTcbPrivilege';value=@()
                clientExtension='{7933F41E-56F8-41D6-A31C-4148A711EE93}'})
            { Read-Definition $script:def } | Should -Throw '*clientExtension*'
        }
    }
}
