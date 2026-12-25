Import-Module "$PSScriptRoot/../../src/WinPolicy/WinPolicy.psd1" -Force

InModuleScope WinPolicy {
    Describe 'Local policy' {
        BeforeAll {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/PolicyFixture.ps1"
        }

        BeforeEach {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/Initialize-Fixture.ps1"
        }

        It 'fills missing lockout intervals without changing the original export' {
            $export = @{LockoutBadCount='0'}
            $full = Get-CompleteSecurity $export @($script:items[5])
            $full.ResetLockoutCount | Should -Be '30'
            $full.LockoutDuration | Should -Be '30'
            $export.Count | Should -Be 1
            Should -Invoke Read-LockoutInterval -Exactly -Times 1
        }
        It 'saves and restores an indefinite lockout duration omitted from the export' {
            Write-FixtureDefinition @($script:items[5])
            Mock Get-FixtureInf {
                '[System Access]'
                "LockoutBadCount = $($script:sim.lockout)"
                '[Privilege Rights]'
                'SeChangeNotifyPrivilege = *S-1-1-0'
            }
            Mock Read-LockoutInterval { ConvertFrom-LockoutInterval -1 1800 }
            Set-LocalPolicy $script:def @options
            (Import-Clixml "$script:backup/state.xml").Intervals.LockoutDuration | Should -BeExactly '-1'
            Restore-LocalPolicy @options
            $script:sim.inf | Should -Contain 'LockoutDuration = -1'
        }
        It 'reads ten separate results without applying' {
            $rows = @(Test-LocalPolicy $script:def)
            $rows.Count | Should -Be 10
            $rows[4].Actual | Should -Be 8
            $rows[0].InDesiredState | Should -BeFalse
            $rows[7].Desired | Should -Be 1
            $script:sim.calls.Count | Should -Be 0
        }
        It 'rejects malformed definitions before export or backup' {
            foreach ($invalid in @(
                '[{"id":"x","description":"x","type":"other","value":1}]',
                '[]', '{}',
                ($([IO.File]::ReadAllText($script:def)) -replace '0CCE922B','XXXXXXXX'),
                ($([IO.File]::ReadAllText($script:def)) -replace ':\s*255',':"255"'),
                ($([IO.File]::ReadAllText($script:def)) -replace 'EnableMulticast','bad\nline'),
                (ConvertTo-Json -InputObject @($script:items[0],$script:items[0]))
            )) {
                Set-Content $script:def $invalid -Encoding UTF8
                { Set-LocalPolicy -DefinitionPath $script:def @options } | Should -Throw
            }
            Should -Invoke Invoke-Native -Times 0
            Test-Path $script:backup | Should -BeFalse
        }
        It 'checks elevation and hashes before changes' {
            $script:sim.admin=$false
            { Set-LocalPolicy -DefinitionPath $script:def @options } | Should -Throw '*administrator*'
            $script:sim.admin=$true
            Mock Get-FileHash { @{Hash='bad'} } -ParameterFilter { $LiteralPath -eq $script:exe }
            { Set-LocalPolicy -DefinitionPath $script:def @options } | Should -Throw '*SHA256*'
            Test-Path $script:backup | Should -BeFalse
        }
        It 'does not change policy or create backups under WhatIf' {
            Set-LocalPolicy -DefinitionPath $script:def @options -WhatIf
            Test-Path $script:backup | Should -BeFalse
            $script:sim.calls.Count | Should -Be 0
        }
        It 'backs up first, overlays audit and can undo all ten changes' {
            $script:sim.domain=$true
            $rows = @(Set-LocalPolicy -DefinitionPath $script:def @options -WarningVariable warnings)
            $warnings | Should -Not -BeNullOrEmpty
            $rows.Count | Should -Be 10
            $script:sim.calls -join ',' | Should -Be '/t,/s,/ac,refresh'
            $script:sim.csv | Should -Contain 'host,,option,,,,1'
            $script:sim.csv | Should -Contain 'host,S-1-1-0,user,{0CCE922B-69AE-11D9-BED3-505054503030},label,exclude,7'
            $script:sim.audit['{0CCE9216-69AE-11D9-BED3-505054503030}'] | Should -Be 3
            $again = Join-Path $script:dir 'again'
            @(Set-LocalPolicy $script:def $again $script:exe).Count | Should -Be 10
            Test-Path $again | Should -BeFalse
            Set-Content "$script:dir/gpt.ini" 'new'
            Restore-LocalPolicy @options -WhatIf
            Test-Path "$script:dir/gpt.ini" | Should -BeTrue
            Restore-LocalPolicy @options -WarningVariable skipped
            "$skipped" | Should -Match 'gpt.ini'
            Get-Content "$script:dir/gpt.ini" | Should -Be 'new'
            $script:sim.inf -join ' ' | Should -Match 'LockoutDuration\s*=\s*30'
            $script:sim.inf -join ' ' | Should -Match 'ResetLockoutCount\s*=\s*30'
            $script:sim.minimum | Should -Be 8
            $script:sim.audit[$script:items[7].guid] | Should -Be 0
            Should -Invoke Write-RawValue -Exactly -Times 5
        }
        It 'restores subtree entries, ignores key prefixes and retains managed values' {
            $entry = $script:items[0]
            Write-FixtureDefinition @($entry)
            $script:sim.registry.EnableMulticast = [pscustomobject]@{Exists=$true; Kind='DWord'; Value=1}
            $jp = [string][char]0x65e5 + [char]0x672c
            Write-FixturePol "$script:dir/Machine/registry.pol" @(
                'Computer',$entry.key,$entry.name,'DWORD:1'
                'Computer',($entry.key+'\child'),'other',"SZ:$jp"
                'Computer',$entry.key,'old','DELETE'
                'Computer',($entry.key+'2'),'ignore','SZ:ignore'
            )
            Set-Content "$script:dir/gpt.ini" 'original'
            Set-LocalPolicy -DefinitionPath $script:def @options
            $script:sim.calls -join ',' | Should -Be '/t,refresh'
            Set-Content "$script:dir/gpt.ini" 'modified'
            Restore-LocalPolicy @options
            $script:sim.text[2] | Should -Be '*'
            $script:sim.text[3] | Should -Be 'CLEAR'
            $script:sim.text | Should -Contain "SZ:$jp"
            $script:sim.text | Should -Contain 'DELETE'
            $script:sim.text | Should -Not -Contain 'SZ:ignore'
            Get-Content "$script:dir/gpt.ini" | Should -Be 'modified'
            Should -Invoke Write-RawValue -Times 0
        }
        It 'warns on drift and restores the last policy value after a deletion' {
            $entry = $script:items[0]
            Write-FixtureDefinition @($entry)
            $script:sim.registry.EnableMulticast = [pscustomobject]@{Exists=$true; Kind='DWord'; Value=2}
            Write-FixturePol "$script:dir/Machine/registry.pol" @(
                'Computer',$entry.key,'*','DELETEALLVALUES'
                'Computer',$entry.key,$entry.name,'DWORD:1'
                'Computer',($entry.key+'\child'),$entry.name,'DELETE'
            )
            Set-LocalPolicy -DefinitionPath $script:def @options -WarningVariable drift
            "$drift" | Should -Match 'disable-llmnr.*policy'
            Restore-LocalPolicy @options -WarningAction Stop
            $script:sim.registry.EnableMulticast.Value | Should -Be 1
            Should -Invoke Write-RawValue -Times 0
        }
        It 'restores absence for a trailing gpedit <Directive> without raw writes' -ForEach @(
            @{Directive='**DeL.enablemulticast'}, @{Directive='**DELVALS.'}
        ) {
            $entry = $script:items[0]
            Write-FixtureDefinition @($entry)
            $script:sim.registry.EnableMulticast = [pscustomobject]@{Exists=$true; Kind='DWord'; Value=0}
            Write-FixturePol "$script:dir/Machine/registry.pol" @(
                'Computer',$entry.key,$entry.name,'DWORD:0'
                'Computer',$entry.key.ToUpperInvariant(),$Directive,'SZ: '
            )
            Set-LocalPolicy $script:def @options -WarningVariable drift
            "$drift" | Should -Match 'disable-llmnr.*policy'
            Restore-LocalPolicy @options
            $script:sim.registry.ContainsKey($entry.name) | Should -BeFalse
            Should -Invoke Write-RawValue -Times 0
        }
        It 'applies and restores a setting whose key already has a record without a value' {
            Write-FixturePol "$script:dir/Machine/registry.pol" @('Computer',$script:items[0].key,'','EMPTY')
            Set-LocalPolicy $script:def @options -Include disable-llmnr
            $script:sim.registry.EnableMulticast.Value | Should -Be 0
            Restore-LocalPolicy @options
            $script:sim.registry.EnableMulticast.Exists | Should -BeFalse
        }
        It 'checks a manual backup for unreadable and unsupported records without LGPO' {
            $pol = "$script:dir/Machine/registry.pol"
            Set-Content $pol 'invalid'
            { Backup-LocalPolicy $script:def $script:backup } | Should -Throw '*DNSClient*save*registry.pol*'
            Write-FixturePol $pol @('Computer',$script:items[0].key,'bad','EMPTY')
            { Backup-LocalPolicy $script:def "$script:backup-2" } | Should -Throw '*DNSClient*save-2*bad*'
            Should -Invoke Invoke-Native -Times 0 -ParameterFilter { $Program -eq $script:exe }
        }
        It 'completes internal writes after the outer confirmation decision' {
            $ConfirmPreference = 'Low'
            Set-LocalPolicy $script:def @options -Confirm:$false
            Test-Path "$script:backup/applied.xml" | Should -BeTrue
            Restore-LocalPolicy @options -Confirm:$false
            Test-Path "$script:backup/restoring.xml" | Should -BeFalse
            $script:sim.minimum | Should -Be 8
        }
        It 'warns on cleanup failure without losing results or the original error' {
            Mock New-WorkDirectory { "$script:dir/missing" }
            Mock Export-EffectivePolicy { @{Security=@{MinimumPasswordLength=8}; Audit=@{}} }
            Write-FixtureDefinition @($script:items[4])
            (Test-LocalPolicy $script:def -WarningVariable cleanup).Actual | Should -Be 8
            "$cleanup" | Should -Match 'missing'
            Mock Export-EffectivePolicy { throw 'original error' }
            { Test-LocalPolicy $script:def -WarningAction Stop } | Should -Throw '*original error*'
        }
        It 'backs up a configured security value and the local audit file' {
            $audit = "$script:dir/Machine/Microsoft/Windows NT/Audit/audit.csv"
            [void][IO.Directory]::CreateDirectory((Split-Path $audit))
            Set-Content $audit 'saved'
            $script:sim.lsa=3
            $script:sim.registry.LmCompatibilityLevel = [pscustomobject]@{Exists=$true; Kind='DWord'; Value=3}
            Backup-LocalPolicy $script:def $script:backup
            { Backup-LocalPolicy $script:def $script:backup } | Should -Throw
            Remove-Item $audit
            Restore-LocalPolicy @options
            Get-Content $audit | Should -Be 'saved'
            $script:sim.inf -join ' ' | Should -Match '4,3'
        }
        It 'applies only a changed security item and stops on a failed restore' {
            Write-FixtureDefinition @($script:items[4],$script:items[5])
            $script:sim.lockout = 5
            Set-LocalPolicy -DefinitionPath $script:def @options
            $script:sim.calls -join ',' | Should -Be '/s,refresh'
            $script:sim.inf -join ' ' | Should -Not -Match 'LockoutBadCount'
            Mock Invoke-Native { return } -ParameterFilter { $Arguments[0] -eq '/s' }
            { Restore-LocalPolicy @options } | Should -Throw '*verification*'
        }
        It 'restores unmanaged values with their original type' {
            Write-FixtureDefinition @($script:items[0])
            $script:sim.registry.EnableMulticast = [pscustomobject]@{Exists=$true; Kind='String'; Value='0'}
            Set-LocalPolicy -DefinitionPath $script:def @options
            Restore-LocalPolicy @options
            $script:sim.registry.EnableMulticast.Kind | Should -Be 'String'
            $script:sim.registry.EnableMulticast.Value | Should -BeExactly '0'
        }
        It 'rejects incomplete backups before writing' {
            Set-Content "$script:dir/gpt.ini" 'version'
            Backup-LocalPolicy $script:def $script:backup
            Remove-Item "$script:backup/gpt.ini"
            { Restore-LocalPolicy @options } | Should -Throw '*Inconsistent*'
            $script:sim.calls.Count | Should -Be 0
        }
        It 'rejects invalid sections, audit ranges and conflicting targets' {
            $json = [IO.File]::ReadAllText($script:def)
            Set-Content $script:def ($json -replace 'System Access','Other') -Encoding UTF8
            { Test-LocalPolicy $script:def } | Should -Throw '*section*'
            Set-Content $script:def ($json -replace ':\s*3\b',':9') -Encoding UTF8
            { Test-LocalPolicy $script:def } | Should -Throw '*audit value*'
            Set-Content $script:def ($json -replace '0CCE9215','0CCE922B') -Encoding UTF8
            { Test-LocalPolicy $script:def } | Should -Throw '*Duplicate target*'
            Should -Invoke Invoke-Native -Times 0
        }
        It 'keeps policy intact when an export fails' {
            Mock Invoke-Native { throw 'export failed' } -ParameterFilter { $Arguments[0] -eq '/export' }
            { Set-LocalPolicy -DefinitionPath $script:def @options } | Should -Throw '*export failed*'
            Test-Path $script:backup | Should -BeFalse
            $script:sim.calls.Count | Should -Be 0
        }
        It 'fails verification when a write has no effect' {
            Mock Read-RawValue { [pscustomobject]@{Exists=$true; Kind='String'; Value='0'} }
            { Set-LocalPolicy -DefinitionPath $script:def @options } | Should -Throw '*verification*'
        }
        It 'recognizes a localized UTF-16 row by position only and rejects duplicates' {
            $path = "$script:dir/localized.csv"
            $name = [string][char]0x76e3 + [char]0x67fb
            $guid = $script:items[8].guid
            $line = "server,$name,$name,$guid,$name,,2"
            Set-Content $path @($name,$line) -Encoding Unicode
            (Read-AuditMap $path)[$guid] | Should -Be 2
            Write-AuditOverlay $path @($script:items[8]) "$path.new"
            (Read-AuditMap "$path.new")[$guid] | Should -Be 3
            Add-Content $path $line -Encoding Unicode
            { Read-AuditMap $path } | Should -Throw '*Duplicate*'
        }
        It 'stops before applying if the system access backup is incomplete' {
            Write-FixtureDefinition @($script:items[4])
            Mock Invoke-Native {
                $lines=@('[System Access]','[Privilege Rights]','SeChangeNotifyPrivilege = *S-1-1-0')
                [IO.File]::WriteAllLines($Arguments[2],[string[]]$lines,[Text.Encoding]::Unicode)
            } -ParameterFilter { $Arguments[0] -eq '/export' }
            { Set-LocalPolicy -DefinitionPath $script:def @options } | Should -Throw '*backup*'
            $script:sim.calls.Count | Should -Be 0
        }
        It 'refuses an incomplete audit snapshot and reads BOM-less text' {
            $path = "$script:dir/sample.csv"
            [IO.File]::WriteAllLines($path,[string[]](Get-FixtureCsv),[Text.Encoding]::Default)
            (Read-AuditMap $path).Count | Should -Be 4
            [IO.File]::WriteAllText($path,'empty')
            { Write-AuditOverlay $path @($script:items[7]) "$path.out" } | Should -Throw
        }
        It 'checks administrator and process bitness before reading or writing policy' {
            $script:sim.admin = $false
            { Test-LocalPolicy 'missing' } | Should -Throw '*administrator*'
            $script:sim.admin = $true
            Mock Test-64BitProcess { $false }
            { Test-LocalPolicy 'missing' } | Should -Throw '*64-bit*'
            { Set-LocalPolicy $script:def @options } | Should -Throw '*64-bit*'
            { Backup-LocalPolicy $script:def $script:backup } | Should -Throw '*64-bit*'
            { Restore-LocalPolicy @options } | Should -Throw '*64-bit*'
            Should -Invoke Invoke-Native -Times 0
            Test-Path $script:backup | Should -BeFalse
        }
        It 'requires a matching local policy DWORD in addition to the live DWORD' {
            $item = $script:items[0]
            Write-FixtureDefinition @($item)
            $script:sim.registry[$item.name] = [pscustomobject]@{Exists=$true;Kind='DWord';Value=0}
            (Test-LocalPolicy $script:def).InDesiredState | Should -BeFalse
            foreach ($action in 'DWORD:1','SZ:0','DELETE','DWORD:0') {
                Write-FixturePol "$script:dir/Machine/registry.pol" @(
                    'Computer',$item.key.ToUpperInvariant(),$item.name.ToLowerInvariant(),$action
                )
                (Test-LocalPolicy $script:def).InDesiredState | Should -Be ($action -eq 'DWORD:0')
            }
            $script:sim.registry[$item.name].Value = 1
            (Test-LocalPolicy $script:def).InDesiredState | Should -BeFalse
        }
    }
}
