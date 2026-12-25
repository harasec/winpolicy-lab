$skip = $env:OS -ne 'Windows_NT' -or $env:WINPOLICY_INTEGRATION -ne '1'
Describe 'Windows Server local policy round trip' -Skip:$skip {
    BeforeAll {
        $root = (Resolve-Path "$PSScriptRoot/../..").Path
        $module = Import-Module "$root/src/WinPolicy/WinPolicy.psd1" -Force -PassThru
        $definition = "$root/policies/baseline.json"
        $exe = "$root/tools/bin/LGPO.exe"

        $logonGuid = '{0CCE9215-69AE-11D9-BED3-505054503030}'
        $lockoutGuid = '{0CCE9217-69AE-11D9-BED3-505054503030}'
        $fileSystemGuid = '{0CCE921D-69AE-11D9-BED3-505054503030}'
        $registryGuid = '{0CCE921E-69AE-11D9-BED3-505054503030}'
        $logoffGuid = '{0CCE9216-69AE-11D9-BED3-505054503030}'

        function Invoke-WithCleanup($Body,$Cleanup) {
            $failure = $null
            try { & $Body }
            catch { $failure = $_ }
            finally {
                try { & $Cleanup } catch {
                    if ($failure) { throw "$failure`nCleanup failed: $_" }
                    throw
                }
            }
            if ($failure) { throw $failure }
        }
        function Invoke-ForEvery($Values, $Body) {
            $failures = @(foreach ($value in $Values) { try { & $Body $value | Out-Null } catch { "${value}: $_" } })
            if ($failures.Count) { throw ($failures -join "`n") }
        }
        function Assert-Lines([string[]]$Expected, [string[]]$Actual) {
            $diff = @(Compare-Object (@('start') + $Expected) (@('start') + $Actual) -CaseSensitive)
            if ($diff.Count) {
                $lines = $diff | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }
                throw "Expected (<=) and actual (=>) differ:`n$($lines -join "`n")"
            }
        }
        function Assert-Applied($Rows,$Count) {
            $failures = @($Rows | Where-Object { !$_.InDesiredState })
            if ($failures.Count) { throw ($failures | Format-List * | Out-String) }
            @($Rows).Count | Should -Be $Count
        }
        function Get-Observation($Label,$DefinitionPath) {
            $path = Join-Path $run $Label
            Backup-LocalPolicy $DefinitionPath $path
            & $module {
                param($Path)
                $items = @(Read-Definition "$Path/definition.json")
                $state = Import-Clixml "$Path/state.xml"
                foreach ($name in 'LockoutDuration','ResetLockoutCount') {
                    "interval $name $($state.Intervals[$name])"
                }
                $audit = Read-AuditMap "$Path/effective.csv"
                $security = Read-Security "$Path/security.inf"
                $keys = @($items | Where-Object type -eq registry | ForEach-Object { $_.key })
                $records = @(Read-RegistryPol "$Path/registry.pol" $keys)
                $positions = @{}
                foreach ($row in $records) {
                    if ($row.Name.StartsWith('**')) { $positions[$row.Key] = 0 }
                }
                foreach ($row in $records) {
                    $key = $row.Key.ToUpperInvariant()
                    if ($positions.ContainsKey($key)) {
                        $positions[$key]++
                        $key += " #$($positions[$key])"
                    }
                    $data = if ($row.Name -match '^\*\*(del\..+|delvals\.)$') { 'delete' }
                    else { "$($row.Type) $($row.Size) $([BitConverter]::ToString($row.Data))" }
                    "pol $key $($row.Name.ToUpperInvariant()) $data"
                }
                foreach ($name in $security.Rights.Keys) {
                    foreach ($sid in $security.Rights[$name]) { "right $name $sid" }
                }
                foreach ($item in $items) {
                    if ($item.type -in 'audit','right') { continue }
                    if ($item.section -eq 'System Access') { $value = $security[$item.name] }
                    else { $value = $state.Raw[$item.id] | Select-Object Exists,Kind,Value | ConvertTo-Json -Compress }
                    "raw $($item.id) $value"
                }
                $targets = @($items | Where-Object type -eq audit | ForEach-Object { $_.guid })
                foreach ($guid in $audit.Keys) {
                    if ($guid -in $targets) { "audit $guid $($audit[$guid])" }
                    else { "other $guid $($audit[$guid])" }
                }
                foreach ($name in 'audit.csv','gpt.ini','registry.pol') {
                    $digest = if ($state.Files[$name]) { (Get-FileHash "$Path/$name").Hash } else { 'absent' }
                    "file $name $digest"
                }
            } $path
        }
        function Invoke-SeedText($Text) {
            & $module {
                param($Text,$Exe,$File)
                Write-UnicodePolicy $File $Text
                Invoke-Lgpo $Exe @('/t',$File) | Out-Null
                Invoke-Native gpupdate.exe @('/force','/target:computer','/wait:-1') | Out-Null
            } $Text $exe "$TestDrive/seed.txt"
        }
        function Invoke-SeedRight($Line) {
            & $module {
                param($Line,$Exe,$File)
                $header = '[Unicode]','Unicode=yes','[Version]','signature="$CHICAGO$"','Revision=1','[Privilege Rights]'
                Write-UnicodePolicy $File (@($header) + $Line)
                Invoke-Lgpo $Exe @('/s',$File) | Out-Null
            } $Line $exe "$TestDrive/seed.inf"
        }
        function Invoke-SeedAudit {
            # Omit Logoff so a refresh must clear its default success setting.
            $items = @(
                @{description='Logon'; guid=$logonGuid; value=1}
                @{description='Account Lockout'; guid=$lockoutGuid; value=1}
                @{description='File System'; guid=$fileSystemGuid; value=3}
                @{description='Registry'; guid=$registryGuid; value=2}
            )
            & $module {
                param($Items,$Exe,$File)
                Get-AuditPolicyText $Items | Set-Content -LiteralPath $File -Encoding ASCII
                Invoke-Lgpo $Exe @('/ac',$File,'/e','audit') | Out-Null
                Invoke-Native gpupdate.exe @('/force','/target:computer','/wait:-1') | Out-Null
            } $items $exe "$TestDrive/seed.csv"
        }
        function Get-AuditEvidence {
            $file = "$env:SystemRoot/System32/GroupPolicy/Machine/Microsoft/Windows NT/Audit/audit.csv"
            if (Test-Path -LiteralPath $file -PathType Leaf) {
                [Convert]::ToBase64String([IO.File]::ReadAllBytes($file))
            } else { 'absent' }
            $lines = @(& "$env:SystemRoot/System32/auditpol.exe" /get /category:* /r)
            if ($LASTEXITCODE -ne 0) { throw "auditpol /get failed ($LASTEXITCODE)" }
            $lines -match '\S'
        }
        function Invoke-WithSeededAudit($Label,$Scenario) {
            $original = @{}
            Invoke-WithCleanup {
                $original.Lines = @(Get-Observation 'original' $definition)
                Invoke-SeedAudit
                $seeded = @(Get-Observation $Label $definition)
                $seeded | Should -Contain "audit $logonGuid 1"
                $seeded | Should -Contain "audit $lockoutGuid 1"
                $seeded | Should -Contain "other $fileSystemGuid 3"
                $seeded | Should -Contain "other $registryGuid 2"
                $seeded | Should -Contain "other $logoffGuid 0"
                ($seeded -match '^file audit\.csv [0-9A-F]{64}$') | Should -Not -BeNullOrEmpty
                Get-Content "$env:SystemRoot/System32/GroupPolicy/gpt.ini" -Raw |
                    Should -Match '(?im)^\s*gPCMachineExtensionNames\s*=.*\{F3CCC681-B74C-4060-9F26-CD84525DCA2A\}'
                & $Scenario $seeded
            } {
                if (Test-Path -LiteralPath "$run/original/state.xml") {
                    Restore-LocalPolicy "$run/original" $exe
                    Assert-Restored $original.Lines 'cleaned' $definition
                }
            }
            Remove-Item -LiteralPath $run -Recurse -Force
        }
        function Assert-Restored($Before,$Label,$DefinitionPath) {
            $after = @(Get-Observation $Label $DefinitionPath)
            # An empty registry.pol can remain. Compare its records, not its file hash.
            Assert-Lines ($Before -notmatch '^file registry\.pol ') ($after -notmatch '^file registry\.pol ')
        }
        function Assert-RoundTrip($Before,$DefinitionPath,$Apply) {
            Invoke-WithCleanup $Apply {
                if (Test-Path -LiteralPath "$save/state.xml") { Restore-LocalPolicy $save $exe }
            }
            Assert-Restored $Before 'after' $DefinitionPath
            & $module { Invoke-Native gpupdate.exe @('/force','/target:computer','/wait:-1') | Out-Null }
            Assert-Restored $Before 'refreshed' $DefinitionPath
            Restore-LocalPolicy $save $exe
            Assert-Restored $Before 'twice' $DefinitionPath
        }
    }

    BeforeEach {
        $run = Join-Path $root ("out/integration-" + [guid]::NewGuid().ToString('N'))
        $save = Join-Path $run 'apply'
        Write-Verbose "Integration backup: $save" -Verbose
    }

    It 'applies, survives refresh, preserves unrelated audit and restores twice' {
        $params = @{DefinitionPath=$definition; BackupPath=$save; LgpoPath=$exe}
        $before = @(Get-Observation 'before' $definition)
        ($before -match '^other ') | Should -Not -BeNullOrEmpty
        $initial = @(Test-LocalPolicy $definition)
        $initial.Count | Should -Be 10
        @($initial | Where-Object { !$_.InDesiredState }).Count | Should -BeGreaterThan 0
        Assert-RoundTrip $before $definition {
            Set-LocalPolicy @params -WhatIf
            Test-Path $save | Should -BeFalse
            Assert-Lines $before @(Get-Observation 'preview' $definition)
            Assert-Applied @(Set-LocalPolicy @params) 10
            Assert-Applied @(Test-LocalPolicy $definition) 10
            $again = Join-Path $run 'again'
            Assert-Applied @(Set-LocalPolicy $definition $again $exe) 10
            Test-Path $again | Should -BeFalse
            & $module { Invoke-Native gpupdate.exe @('/force','/target:computer','/wait:-1') | Out-Null }
            Assert-Applied @(Test-LocalPolicy $definition) 10
            $updated = @(Get-Observation 'updated' $definition)
            Assert-Lines ($before -match '^other ') ($updated -match '^other ')
        }
        Remove-Item -LiteralPath $run -Recurse -Force
    }

    It 'applies a setting to a key above one that was restored' {
        $key = 'Software\Policies\WinPolicyTest\' + [guid]::NewGuid().ToString('N')
        $fixture = "$TestDrive/parent.json"
        ConvertTo-Json -InputObject @(
            @{id='child'; description='fixture'; type='registry'; key="$key\Mid\Child"; name='child'; kind='DWORD'; value=1}
            @{id='parent'; description='fixture'; type='registry'; key=$key; name='parent'; kind='DWORD'; value=1}
        ) | Set-Content $fixture -Encoding UTF8
        $before = @(Get-Observation 'before' $fixture)
        $child = "$run/child"
        Invoke-WithCleanup {
            Assert-Applied @(Set-LocalPolicy $fixture $child $exe -Include child) 1
        } {
            if (Test-Path -LiteralPath "$child/state.xml") { Restore-LocalPolicy $child $exe }
        }
        # Clearing the child makes LGPO record the key above it without a value.
        $pol = [IO.File]::ReadAllBytes("$env:SystemRoot/System32/GroupPolicy/Machine/registry.pol")
        [Text.Encoding]::Unicode.GetString($pol) | Should -Match ([regex]::Escape("[$key\Mid`0;`0;"))
        Invoke-WithCleanup {
            Assert-Applied @(Set-LocalPolicy $fixture $save $exe -Include parent) 1
        } {
            if (Test-Path -LiteralPath "$save/state.xml") { Restore-LocalPolicy $save $exe }
        }
        Assert-Restored $before 'after' $fixture
        Remove-Item -LiteralPath $run -Recurse -Force
    }

    It 'restores two changes to <Name> only in reverse order' -ForEach @(
        @{Name='one key'; Child=''; Message='*WinPolicyTest*Restore later backups first*'}
        @{Name='a key and its subkey'; Child='\Mid\Child'; Message='*WinPolicyTest*Restore later backups first*'}
        @{Name='the lockout values'; Message='*LockoutDuration*Restore later backups first*'}
    ) {
        $key = 'Software\Policies\WinPolicyTest\' + [guid]::NewGuid().ToString('N')
        $fixture = "$TestDrive/order.json"
        $items = if ($null -ne $Child) {
            @{id='first'; description='fixture'; type='registry'; key=$key; name='first'; kind='DWORD'; value=1}
            @{id='second'; description='fixture'; type='registry'; key="$key$Child"; name='second'; kind='DWORD'; value=1}
        } else {
            $lockout = @{description='fixture'; type='security'; section='System Access'}
            $lockout + @{id='first'; name='LockoutBadCount'; value=7}
            $lockout + @{id='second'; name='LockoutDuration'; value=47}
        }
        ConvertTo-Json -InputObject $items | Set-Content $fixture -Encoding UTF8
        $before = @(Get-Observation 'before' $fixture)
        $second = "$run/second"
        Invoke-WithCleanup {
            Assert-Applied @(Set-LocalPolicy $fixture $save $exe -Include first) 1
            Assert-Applied @(Set-LocalPolicy $fixture $second $exe -Include second) 1
            { Restore-LocalPolicy $save $exe } | Should -Throw $Message
            Assert-Applied @(Test-LocalPolicy $fixture) 2
        } {
            Invoke-ForEvery @($second,$save) {
                param($Path)
                if (Test-Path -LiteralPath "$Path/state.xml") { Restore-LocalPolicy $Path $exe }
            }
        }
        Assert-Restored $before 'after' $fixture
        Remove-Item -LiteralPath $run -Recurse -Force
    }

    BeforeDiscovery {
        $auditCases = @(
            @{Name='every item'; Selection=@{}; ExpectedCount=10}
            @{Name='everything but audit'; Selection=@{Exclude='process-creation','logon','account-lockout'}; ExpectedCount=7}
        )
    }

    It 'restores an existing audit policy after applying <Name>' -ForEach $auditCases {
        Invoke-WithSeededAudit 'before' {
            param($Before)
            $evidence = @(Get-AuditEvidence)
            # Two empty readings would also be equal.
            $evidence[0] | Should -Not -Be 'absent'
            $evidence.Count | Should -BeGreaterThan 60
            Assert-RoundTrip $Before $definition {
                Assert-Applied @(Set-LocalPolicy $definition $save $exe @Selection) $ExpectedCount
                foreach ($label in 'applied','updated') {
                    if ($label -eq 'updated') {
                        & $module { Invoke-Native gpupdate.exe @('/force','/target:computer','/wait:-1') | Out-Null }
                    }
                    Assert-Applied @(Test-LocalPolicy $definition @Selection) $ExpectedCount
                    $current = @(Get-Observation $label $definition)
                    Assert-Lines ($Before -match '^other ') ($current -match '^other ')
                    if ($Selection.ContainsKey('Exclude')) {
                        Assert-Lines ($Before -match '^audit ') ($current -match '^audit ')
                        Assert-Lines ($Before -match '^file audit\.csv ') ($current -match '^file audit\.csv ')
                    } else {
                        $current | Should -Contain "audit $logonGuid 3"
                        $current | Should -Not -Contain ($Before -match '^file audit\.csv ')[0]
                    }
                }
            }
            Assert-Lines $evidence @(Get-AuditEvidence)
        }
    }

    It 'restores audit values that had drifted from the policy after applying <Name>' -ForEach $auditCases {
        Invoke-WithSeededAudit 'configured' {
            param($Configured)
            & $module {
                param($FileSystem,$Logoff)
                Invoke-Native auditpol.exe @('/set',"/subcategory:$FileSystem",'/success:disable','/failure:disable') | Out-Null
                Invoke-Native auditpol.exe @('/set',"/subcategory:$Logoff",'/success:enable') | Out-Null
            } $fileSystemGuid $logoffGuid
            $before = @(Get-Observation 'before' $definition)
            $before | Should -Contain "other $fileSystemGuid 0"
            ($before -like "other $logoffGuid [13]") | Should -Not -BeNullOrEmpty
            Assert-Lines ($Configured -match '^file audit\.csv ') ($before -match '^file audit\.csv ')

            Invoke-WithCleanup {
                Assert-Applied @(Set-LocalPolicy $definition $save $exe @Selection) $ExpectedCount
                Test-Path -LiteralPath "$save/state.xml" | Should -BeTrue
            } {
                if (Test-Path -LiteralPath "$save/state.xml") { Restore-LocalPolicy $save $exe }
            }
            # With audit excluded, the forced refresh during Apply already cleared the drift.
            if ($Selection.ContainsKey('Exclude')) { Assert-Restored $Configured 'after' $definition }
            else { Assert-Restored $before 'after' $definition }
            & $module { Invoke-Native gpupdate.exe @('/force','/target:computer','/wait:-1') | Out-Null }
            Assert-Restored $Configured 'refreshed' $definition
        }
    }

    It 'restores hidden lockout intervals when lockout was disabled' {
        $fixture = "$TestDrive/lockout.json"
        $values = [ordered]@{LockoutBadCount=5; ResetLockoutCount=15; LockoutDuration=15; AllowAdministratorLockout=1}
        $items = foreach ($name in $values.Keys) {
            @{id=$name; description='lockout'; type='security'; section='System Access'; name=$name; value=$values[$name]}
        }
        ConvertTo-Json -InputObject $items | Set-Content $fixture -Encoding UTF8
        $original = @{Before=@(Get-Observation 'original' $fixture)}
        $disabled = $original.Before -contains 'raw LockoutBadCount 0'
        Invoke-WithCleanup {
            # Expose the administrator setting before changing it.
            if ($disabled) {
                & $module { Invoke-Native net.exe @('accounts','/lockoutthreshold:5') | Out-Null }
            }
            $original.Enabled = @(Get-Observation 'enabled' $fixture)
            ($original.Enabled -match '^raw AllowAdministratorLockout [01]') | Should -Not -BeNullOrEmpty
            & $module {
                Invoke-Native net.exe @('accounts','/lockoutduration:43','/lockoutwindow:21') | Out-Null
                Invoke-Native net.exe @('accounts','/lockoutthreshold:0') | Out-Null
            }
            $before = @(Get-Observation 'before' $fixture)
            $before | Should -Contain 'raw LockoutBadCount 0'
            $before | Should -Contain 'interval LockoutDuration 43'
            $before | Should -Contain 'interval ResetLockoutCount 21'
            Assert-RoundTrip $before $fixture {
                Assert-Applied @(Set-LocalPolicy $fixture $save $exe) 4
                Assert-Applied @(Test-LocalPolicy $fixture) 4
            }
        } {
            Invoke-WithCleanup {
                if (Test-Path -LiteralPath "$run/enabled/state.xml") {
                    Restore-LocalPolicy "$run/enabled" $exe
                    Assert-Restored $original.Enabled 'enabled-again' $fixture
                }
            } {
                if ($disabled) {
                    & $module { Invoke-Native net.exe @('accounts','/lockoutthreshold:0') | Out-Null }
                }
                Assert-Restored $original.Before 'cleaned' $fixture
            }
        }
        Remove-Item -LiteralPath $run -Recurse -Force
    }

    It 'round trips typed settings and compares every right across refreshes' {
        $fixture = "$root/tests/Integration/types.json"
        $initial = @(Test-LocalPolicy $fixture)
        foreach ($row in $initial | Where-Object Type -eq right) {
            if ($row.Id -eq 'empty') { $row.Actual | Should -BeNullOrEmpty }
            foreach ($sid in $row.Actual) { $sid | Should -Be 'S-1-5-32-546' }
        }
        # Windows stores a blank message as a lone terminator, which must not count as set.
        ($initial | Where-Object Id -eq message).Status | Should -Be 'NonCompliant'
        $items = @(& $module { param($Path) Read-Definition $Path } $fixture)
        $seeded = @{
            obsolete = @{Exists=$true;Kind='String';Value='old'}
            message = @{Exists=$true;Kind='String';Value='Original notice'}
            labels = @{Exists=$true;Kind='MultiString';Value=@('Old one','Old two')}
        }
        $original = @{}
        foreach ($id in $seeded.Keys) {
            $original[$id] = & $module { param($Item) Read-RawValue $Item } ($items | Where-Object id -eq $id)
        }
        Invoke-WithCleanup {
            # Seed a live value so DELETE must run even on a clean machine, and a message without the
            # extra terminator that the security template adds.
            foreach ($id in $seeded.Keys) {
                & $module { param($Item,$Raw) Write-RawValue $Item $Raw } ($items | Where-Object id -eq $id) $seeded[$id]
            }
            # The export lists the guest by name, and the same run renames that account. It also renames
            # the administrator, which is often the account that has to run the restore.
            Invoke-SeedRight 'SeDenyInteractiveLogonRight = Guest','SeDenyBatchLogonRight = *S-1-5-32-546,*S-1-5-32-551'
            $before = @(Get-Observation 'before' $fixture)
            ($before -match '^right SeDenyInteractiveLogonRight S-1-5-21-[0-9-]+-501$') | Should -Not -BeNullOrEmpty
            @($before -match '^right SeDenyBatchLogonRight ').Count | Should -Be 2
            Assert-RoundTrip $before $fixture {
                Assert-Applied @(Set-LocalPolicy $fixture $save $exe) 17
                Assert-Applied @(Test-LocalPolicy $fixture) 17
                Assert-Applied @(Test-LocalPolicy $fixture -Effective) 17
                & $module { Invoke-Native gpupdate.exe @('/force','/target:computer','/wait:-1') | Out-Null }
                Assert-Applied @(Test-LocalPolicy $fixture) 17
                $expected = ($items | Where-Object id -eq message).value
                (Test-LocalPolicy $fixture -Include 'message').Actual | Should -BeExactly $expected
                $updated = @(Get-Observation 'updated' $fixture)
                ($updated -match ' \*\*DEL\.OBSOLETE delete$') | Should -Not -BeNullOrEmpty
            }
        } {
            Invoke-WithCleanup {
                Invoke-ForEvery $seeded.Keys {
                    param($Id)
                    & $module { param($Item,$Raw) Write-RawValue $Item $Raw } ($items | Where-Object id -eq $Id) $original[$Id]
                }
            } {
                Invoke-SeedRight @(foreach ($row in $initial | Where-Object Id -in 'deny-interactive','deny-batch') {
                    & $module { param($Item,$Members) Format-RightAssignment $Item.name $Members } `
                        ($items | Where-Object id -eq $row.Id) $row.Actual
                })
            }
            # The seeds must be gone, or a later run would start from a different state.
            $final = @(Test-LocalPolicy $fixture)
            foreach ($row in $initial) {
                $last = $final | Where-Object Id -eq $row.Id
                "$($row.Id) $($last.Actual -join '|')" | Should -BeExactly "$($row.Id) $($row.Actual -join '|')"
            }
        }
        Remove-Item -LiteralPath $run -Recurse -Force
    }

    It 'imports exported GPO backups with LGPO and restores <File>' -ForEach @(
        @{File='policies/baseline.json'}, @{File='tests/Integration/types.json'}
    ) {
        $fixture = Join-Path $run 'export.json'
        [void](New-Item -ItemType Directory $run)
        $items = @(& $module { param($Path) Read-Definition $Path } "$root/$File")
        # LGPO registers every extension that the backup lists. This one has no effect without its service.
        $search = '{7933F41E-56F8-41D6-A31C-4148A711EE93}'
        $items[0] | Add-Member clientExtension $search
        ConvertTo-Json -InputObject $items -Depth 5 | Set-Content $fixture -Encoding UTF8
        $before = @(Get-Observation 'before' $fixture)
        @(Test-LocalPolicy $fixture | Where-Object { !$_.InDesiredState }).Count | Should -BeGreaterThan 0
        Assert-RoundTrip $before $fixture {
            Backup-LocalPolicy $fixture $save
            $gpo = Export-GpoBackup $fixture "$run/gpo" 'Sample policy'
            & $module { param($Exe,$Path) Invoke-Lgpo $Exe @('/g',$Path) | Out-Null } $exe "$run/gpo/$($gpo.Id)"
            & $module { Invoke-Native gpupdate.exe @('/force','/target:computer','/wait:-1') | Out-Null }
            Assert-Applied @(Test-LocalPolicy $fixture) $items.Count
            Get-Content "$env:SystemRoot/System32/GroupPolicy/gpt.ini" -Raw | Should -BeLike "*gPCMachineExtensionNames=*$search*"
        }
        Remove-Item -LiteralPath $run -Recurse -Force
    }

    It 'imports the user half of an exported GPO backup' {
        $key = 'Software\Policies\WinPolicyTest\' + [guid]::NewGuid().ToString('N')
        $fixture = Join-Path $TestDrive 'gpo-user.json'
        $item = @{id='user'; description='fixture'; type='registry'; scope='user'; key=$key; name='Text'; kind='SZ'; value='A, B'}
        ConvertTo-Json -InputObject @($item) | Set-Content $fixture -Encoding UTF8
        $gpo = Export-GpoBackup $fixture "$TestDrive/gpo-user" 'Sample user policy'
        Invoke-WithCleanup {
            & $module { param($Exe,$Path) Invoke-Lgpo $Exe @('/g',$Path) | Out-Null } $exe "$TestDrive/gpo-user/$($gpo.Id)"
            $records = @(& $module { param($Path,$Key) Read-RegistryPol $Path $Key } `
                "$env:SystemRoot/System32/GroupPolicy/User/registry.pol" $key)
            $records.Count | Should -Be 1
            "$($records[0].Name) $($records[0].Type) $([Text.Encoding]::Unicode.GetString($records[0].Data))" |
                Should -BeExactly "Text 1 A, B`0"
        } {
            Invoke-SeedText "User`r`n$key`r`n*`r`nCLEAR"
        }
    }

    It 'evaluates user policies in every loaded profile' {
        $path = 'Software\Policies\WinPolicyLab'
        $fixture = Join-Path $TestDrive 'user.json'
        $item = @{id='user'; description='fixture'; type='registry'; scope='user'; key=$path; name='Flag'; kind='DWORD'; value=1}
        ConvertTo-Json -InputObject @($item) | Set-Content $fixture -Encoding UTF8
        $users = [Microsoft.Win32.Registry]::Users
        $sids = @($users.GetSubKeyNames() -match '\AS-1-(5-21|12-1)(-[0-9]+)+\z')
        if (!$sids.Count) {
            # Nobody is signed in, for example when the tests run as SYSTEM.
            (Test-LocalPolicy $fixture -Effective).Status | Should -Be 'NotEvaluated'
            return
        }
        foreach ($sid in $sids) {
            $existing = $users.OpenSubKey("$sid\$path")
            if ($existing) { $existing.Dispose(); throw "Unexpected key in $sid." }
        }
        function Write-UserFlag($Sid, $Value) {
            $key = $users.CreateSubKey("$Sid\$path")
            try { $key.SetValue('Flag', $Value, 'DWord') } finally { $key.Dispose() }
        }
        Invoke-WithCleanup {
            (Test-LocalPolicy $fixture -Effective).Status | Should -Be 'NonCompliant'
            foreach ($sid in $sids) { Write-UserFlag $sid 1 }
            $row = Test-LocalPolicy $fixture -Effective
            $row.Status | Should -Be 'Compliant'
            @($row.Actual) -join ',' | Should -Be '1'
            Write-UserFlag $sids[-1] 0
            (Test-LocalPolicy $fixture -Effective).Status | Should -Be 'NonCompliant'
        } {
            Invoke-ForEvery $sids { param($Sid) $users.DeleteSubKeyTree("$Sid\$path", $false) }
        }
    }

    It 'restores existing typed records and deletion directives under a changed key' {
        $key = 'Software\Policies\WinPolicyTest\' + [guid]::NewGuid().ToString('N')
        $fixture = Join-Path $TestDrive 'seed.json'
        $item = @{id='seed'; description='fixture'; type='registry'; key=$key; name='Target'; kind='DWORD'; value=1}
        ConvertTo-Json -InputObject @($item) | Set-Content $fixture -Encoding UTF8
        $jp = [string][char]0x65e5 + [char]0x672c + [char]0x8a9e
        $blocks = @(
            "Computer`r`n$key`r`nTarget`r`nDWORD:2"
            "Computer`r`n$key`r`nText`r`nSZ:$jp"
            "Computer`r`n$key`r`nPath`r`nSZ:C:\\new"
            "Computer`r`n$key`r`nExpanded`r`nEXSZ:%SystemRoot%\\Temp"
            "Computer`r`n$key`r`nBytes`r`nBINARY:00,0A,5D,FF"
            "Computer`r`n$key`r`n(Default)`r`nSZ:base"
            "Computer`r`n$key\Unused`r`n*`r`nDELETEALLVALUES"
            "Computer`r`n$key\Unused`r`nFirst`r`nDWORD:1"
            "Computer`r`n$key\Unused`r`nSecond`r`nDWORD:2"
            "Computer`r`n$key\Child`r`nList`r`nMULTISZ:one\0two"
            "Computer`r`n$key\Child`r`nLarge`r`nQWORD:0x100000001"
            "Computer`r`n$key\Child`r`nSmall`r`nDWORD:42"
            "Computer`r`n$key\Child`r`nOld`r`nDELETE"
        )
        Invoke-WithCleanup {
            Invoke-SeedText ($blocks -join "`r`n`r`n")
            $before = @(Get-Observation 'seed-before' $fixture)
            $records = @($before -match '^pol ')
            if ($records.Count -ne $blocks.Count -or !($records -match ' \*\*DEL\.OLD ') -or
                !($records -match ' TEXT 1 8 E5-65-2C-67-9E-8A-00-00$') -or
                !($records -match ' PATH 1 14 43-00-3A-00-5C-00-6E-00-65-00-77-00-00-00$') -or
                !($records -match ' EXPANDED 2 ') -or !($records -match ' BYTES 3 4 00-0A-5D-FF$') -or
                !($records -match '  1 10 62-00-61-00-73-00-65-00-00-00$') -or
                !($records -match ' #1 \*\*DELVALS\. ') -or
                !($records -match ' #2 FIRST ') -or !($records -match ' #3 SECOND ') -or
                !($records -match ' LIST 7 ') -or !($records -match ' LARGE 11 ') -or
                !($records -match ' SMALL 4 ') -or !($records -match ' TARGET 4 4 02-00-00-00$')) {
                throw "Unexpected seed records:`n$($records -join "`n")"
            }
            Assert-RoundTrip $before $fixture {
                Assert-Applied @(Set-LocalPolicy $fixture $save $exe) 1
                Test-Path "$save/state.xml" | Should -BeTrue
            }
        } {
            Invoke-SeedText "Computer`r`n$key`r`n*`r`nCLEAR"
        }
        Remove-Item -LiteralPath $run -Recurse -Force
    }
}
