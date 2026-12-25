Import-Module "$PSScriptRoot/../../src/WinPolicy/WinPolicy.psd1" -Force

InModuleScope WinPolicy {
    Describe 'Registry policy records' {
        BeforeAll {
            . "$((Get-Module WinPolicy).ModuleBase)/../../tests/Unit/PolicyFixture.ps1"
            $path = Join-Path $TestDrive 'registry.pol'
            $jp = [string][char]0x65e5 + [char]0x672c
        }

        It 'reads raw fields including default names, directives, embedded delimiters and empty data' {
            Write-FixturePol $path @(
                'Computer','K','Test','DWORD:513'
                'Computer','K\Nested','',"SZ:$jp"
                'Computer','K','list',"MULTISZ:a`0b"
                'Computer','K','old','DELETE'
                'Computer','K','bin','BINARY'
                'Computer','K','none','EMPTY'
                'Computer','K2','other','DWORD:0'
            )
            $rows = @(Read-RegistryPol $path @('k','K\Nested'))
            $rows.Count | Should -Be 6
            $rows[0].Type | Should -Be 4
            $rows[0].Size | Should -Be 4
            $rows[0].Data -join ',' | Should -Be '1,2,0,0'
            $rows[1].Name | Should -BeExactly ''
            $rows[1].Key | Should -BeExactly 'K\Nested'
            $rows[1].Type | Should -Be 1
            [Text.Encoding]::Unicode.GetString($rows[1].Data) | Should -BeExactly "$jp`0"
            $rows[2].Type | Should -Be 7
            $rows[2].Data -join ',' | Should -Be '97,0,0,0,98,0,0,0,0,0'
            $rows[3].Name | Should -BeExactly '**del.old'
            $rows[4].Data -join ',' | Should -Be '93,0,255'
            $rows[5].Data.Length | Should -Be 0
            @(Read-RegistryPol $path).Count | Should -Be 7
        }
        It 'ignores records that hold only a key' {
            Write-FixturePol $path @(
                'Computer','K','','EMPTY'
                'Computer','K\Child','','EMPTY'
                'Computer','K','','SZ:default'
                'Computer','K','named','EMPTY'
            )
            $rows = @(Read-RegistryPol $path @('K'))
            $rows.Count | Should -Be 2
            $rows[0].Type | Should -Be 1
            $rows[1].Name | Should -BeExactly 'named'
        }
        It 'keeps an unnamed record that has <Name>' -ForEach @(
            @{Name='a type but no data'; Action='EMPTY'; Type=3; Size=0}
            @{Name='data but no type'; Action='DWORD:1'; Type=0; Size=4}
        ) {
            Write-FixturePol $path @('Computer','K','',$Action)
            $bytes = [IO.File]::ReadAllBytes($path)
            $bytes[20] = $Type
            [IO.File]::WriteAllBytes($path,$bytes)
            $rows = @(Read-RegistryPol $path)
            $rows.Count | Should -Be 1
            $rows[0].Type | Should -Be $Type
            $rows[0].Size | Should -Be $Size
        }
        It 'checks the end of a record that holds only a key' {
            Write-FixturePol $path @('Computer','K','','EMPTY')
            $bytes = [IO.File]::ReadAllBytes($path)
            $bytes[32] = 255
            [IO.File]::WriteAllBytes($path,$bytes)
            { Read-RegistryPol $path } | Should -Throw '*Invalid registry.pol*'
        }
        It 'rejects malformed headers, strings, delimiters, lengths and trailing bytes' {
            Write-FixturePol $path @('Computer','K','V','DWORD:1')
            $bytes = [IO.File]::ReadAllBytes($path)
            foreach ($pos in 0,4,8,12,14,18,20,26,30,32,38) {
                $bad = $bytes.Clone()
                $bad[$pos] = 255
                [IO.File]::WriteAllBytes($path,$bad)
                { Read-RegistryPol $path } | Should -Throw '*registry.pol*'
            }
            foreach ($length in 0,7,10,13,33,39,41) {
                $bad = [byte[]]::new($length)
                [array]::Copy($bytes,$bad,[Math]::Min($length,$bytes.Length))
                [IO.File]::WriteAllBytes($path,$bad)
                { Read-RegistryPol $path } | Should -Throw '*registry.pol*'
            }
        }
        It 'reports the key and value if the declared size exceeds the file' {
            Write-FixturePol $path @('Computer','K','V','DWORD:1')
            $bytes = [IO.File]::ReadAllBytes($path)
            $bytes[28] = 5
            [IO.File]::WriteAllBytes($path,$bytes)
            { Read-RegistryPol $path } | Should -Throw '*K\V*'
        }
        It 'ignores type and payload only for deletion directives' {
            Write-FixturePol $path @(
                'Computer','K','**DeL.A','SZ: '
                'Computer','K','**DELVALS.','SZ: '
            )
            $gpedit = @(Read-RegistryPol $path)
            Write-FixturePol $path @('Computer','k','a','DELETE','Computer','k','*','DELETEALLVALUES')
            $lgpo = @(Read-RegistryPol $path)
            $lgpo[0].Type = 3
            @(Compare-PolicyRecords $gpedit $lgpo).Count | Should -Be 0
            $lgpo[0].Name = '**del.b'
            @(Compare-PolicyRecords $gpedit $lgpo).Count | Should -BeGreaterThan 0
        }
        It 'checks order only within keys containing a directive' {
            Write-FixturePol $path @(
                'Computer','K','*','DELETEALLVALUES'
                'Computer','Other','A','DWORD:1'
                'Computer','k','A','DWORD:1'
                'Computer','Other','B','DWORD:2'
                'Computer','K','B','DWORD:2'
            )
            $rows = @(Read-RegistryPol $path)
            @(Compare-PolicyRecords $rows ($rows[3,0,2,4,1])).Count | Should -Be 0
            @(Compare-PolicyRecords $rows ($rows[2,1,0,3,4])).Count | Should -BeGreaterThan 0
            $rows[0].Name = '**SecureKey'
            @(Compare-PolicyRecords $rows ($rows[0,1,4,3,2])).Count | Should -BeGreaterThan 0
        }
        It 'compares names without case and preserves multiplicity, type and data' {
            Write-FixturePol $path @('Computer','K','A','DWORD:1','Computer','K','B','DWORD:2')
            $left = @(Read-RegistryPol $path)
            Write-FixturePol $path @('Computer','k','b','DWORD:2','Computer','K','a','DWORD:1')
            $right = @(Read-RegistryPol $path)
            @(Compare-PolicyRecords $left $right).Count | Should -Be 0
            @(Compare-PolicyRecords $left ($right + $right)).Count | Should -Be 2
            $right[0].Type = 3
            @(Compare-PolicyRecords $left $right).Count | Should -Be 2
            $right[0].Type = 4
            $right[0].Data[0] = 0
            @(Compare-PolicyRecords $left $right).Count | Should -Be 2
        }
    }

    Describe 'LGPO text from registry.pol' {
        BeforeAll {
            function New-FixtureRecord($Name, $Type, [byte[]]$Data) {
                [pscustomobject]@{Key='K\Child'; Name=$Name; Type=$Type; Size=$Data.Length; Data=$Data}
            }
            $utf = [Text.Encoding]::Unicode
            $jp = [string][char]0x65e5 + [char]0x672c
        }

        It 'keeps four lines per record, unsigned numbers, binary bytes and the default value' {
            $rows = @(
                New-FixtureRecord '' 1 $utf.GetBytes("$jp`0")
                New-FixtureRecord 'D' 4 (1,0,0,128)
                New-FixtureRecord 'Q' 11 (255,255,255,255,255,255,255,255)
                New-FixtureRecord 'B' 3 (0,10,93,255)
            )
            $entries = @(ConvertTo-LgpoEntry $rows)
            $entries.Count | Should -Be 4
            $entries[0] | Should -BeExactly "Computer`r`nK\Child`r`n(Default)`r`nSZ:$jp"
            $entries[1] | Should -BeExactly "Computer`r`nK\Child`r`nD`r`nDWORD:2147483649"
            $entries[2] | Should -BeExactly "Computer`r`nK\Child`r`nQ`r`nQWORD:18446744073709551615"
            $entries[3] | Should -BeExactly "Computer`r`nK\Child`r`nB`r`nBINARY:00,0A,5D,FF"
        }
        It 'matches raw registry types and preserves unexpanded data' {
            $expanded = Get-PolicyRawValue (New-FixtureRecord 'E' 2 $utf.GetBytes("%TEMP%`0"))
            $expanded.Kind | Should -Be 'ExpandString'
            $expanded.Value | Should -BeExactly '%TEMP%'
            (Get-PolicyRawValue (New-FixtureRecord 'S' 1 $utf.GetBytes("a`0"))).Value | Should -BeExactly 'a'
            $multi = Get-PolicyRawValue (New-FixtureRecord 'M' 7 $utf.GetBytes("a`0b`0`0"))
            $multi.Value -join ',' | Should -BeExactly 'a,b'
            (Get-PolicyRawValue (New-FixtureRecord 'B' 3 (0,255))).Value -join ',' | Should -Be '0,255'
            (Get-PolicyRawValue (New-FixtureRecord 'Q' 11 ([BitConverter]::GetBytes([long]-1)))).Value | Should -Be -1
        }
        It 'escapes each string and distinguishes literal backslashes from list separators' {
            $rows = @(
                New-FixtureRecord 'S' 1 $utf.GetBytes("C:\new`r`n$jp`0")
                New-FixtureRecord 'E' 2 $utf.GetBytes("%TEMP%\run`n`r`0")
                New-FixtureRecord 'M' 7 $utf.GetBytes("one\0`rtwo`0$jp`n`0`0")
                New-FixtureRecord 'Empty' 1 $utf.GetBytes("`0")
            )
            $entries = @(ConvertTo-LgpoEntry $rows)
            $entries[0] | Should -BeExactly "Computer`r`nK\Child`r`nS`r`nSZ:C:\\new\r\n$jp"
            $entries[1] | Should -BeExactly "Computer`r`nK\Child`r`nE`r`nEXSZ:%TEMP%\\run\n\r"
            $entries[2] | Should -BeExactly "Computer`r`nK\Child`r`nM`r`nMULTISZ:one\\0\rtwo\0$jp\n"
            $entries[3] | Should -BeExactly "Computer`r`nK\Child`r`nEmpty`r`nSZ:"
        }
        It 'recognizes deletion directives without changing the target name' {
            $rows = @(
                New-FixtureRecord '**DeL.Old.Name' 1 (0,0)
                New-FixtureRecord '**DeLvAlS.' 1 (0,0)
            )
            $entries = @(ConvertTo-LgpoEntry $rows)
            $entries[0] | Should -BeExactly "Computer`r`nK\Child`r`nOld.Name`r`nDELETE"
            $entries[1] | Should -BeExactly "Computer`r`nK\Child`r`n*`r`nDELETEALLVALUES"
        }
        It 'identifies the key and value for unsupported or malformed records' {
            $badSize = New-FixtureRecord 'BadSize' 3 (1,2)
            $badSize.Size = 3
            $rows = @(
                $badSize
                New-FixtureRecord '**SecureKey' 1 (0,0)
                New-FixtureRecord '**del.' 1 (0,0)
                New-FixtureRecord '**delvals.extra' 1 (0,0)
                New-FixtureRecord 'Unknown' 99 (0,0)
                New-FixtureRecord 'ShortDword' 4 (1,2,3)
                New-FixtureRecord 'NoTerminator' 1 @()
                New-FixtureRecord 'LongQword' 11 (1,2,3,4,5,6,7,8,9)
                New-FixtureRecord 'Odd' 1 (65,0,0)
                New-FixtureRecord 'Surrogate' 2 (0,216,0,0)
                New-FixtureRecord 'Unterminated' 1 $utf.GetBytes('x')
                New-FixtureRecord 'Embedded' 2 $utf.GetBytes("x`0y`0")
                New-FixtureRecord 'SingleNul' 7 $utf.GetBytes("x`0")
                New-FixtureRecord 'EarlyEnd' 7 $utf.GetBytes("x`0`0y`0`0")
            )
            foreach ($row in $rows) {
                $name = [System.Management.Automation.WildcardPattern]::Escape($row.Name)
                { ConvertTo-LgpoEntry $row } | Should -Throw "*K\Child*$name*"
            }
        }
        It 'rejects line breaks in keys and value names' {
            foreach ($break in "`r","`n") {
                $row = New-FixtureRecord "Bad$break" 1 (0,0)
                { ConvertTo-LgpoEntry $row } | Should -Throw '*Child*Bad*'
                $row.Key = "Key$break"
                $row.Name = 'Name'
                { ConvertTo-LgpoEntry $row } | Should -Throw '*Key*Name*'
            }
        }
    }

    Describe 'Audit formats' {
        BeforeAll {
            $path = Join-Path $TestDrive 'audit.csv'
            $item = @{guid='{0CCE9215-69AE-11D9-BED3-505054503030}'; value=3}
            $jp = [string][char]0x76e3 + [char]0x67fb
            $user = '"host,one","S-1-5-18",user,' + $item.guid + ',x,,2'
            $other = "host,S-1-5-19,user,$($item.guid),x,,1"
            $prefix = "$user`r`n$other`r`nhost,$jp,$jp,$($item.guid),"
        }
        It 'preserves BOMs and ignores both quoted and unquoted SIDs even without exclusions' {
            foreach ($encoding in @([Text.Encoding]::Unicode,[Text.Encoding]::BigEndianUnicode,
                [Text.UTF8Encoding]::new($true),[Text.UTF8Encoding]::new($false))) {
                $text = $prefix + "x,,0`r`n"
                if (!$encoding.GetPreamble().Length) { $text = $text.Replace($jp,'ascii') }
                [IO.File]::WriteAllText($path,$text,$encoding)
                (Read-AuditMap $path)[$item.guid] | Should -Be 0
                Write-AuditOverlay $path @($item) "$path.out"
                [IO.File]::WriteAllText("$path.ref",$text.Replace('x,,0','Success and Failure,,3'),$encoding)
                (Get-FileHash "$path.out").Hash | Should -Be (Get-FileHash "$path.ref").Hash
            }
        }
        It 'round trips a BOM-less CP932 file with localized fields' {
            if ($PSVersionTable.PSEdition -eq 'Core') {
                [Text.Encoding]::RegisterProvider([Text.CodePagesEncodingProvider]::Instance)
            }
            Mock Get-AuditEncoding { [Text.Encoding]::GetEncoding(932) }
            $encoding = [Text.Encoding]::GetEncoding(932)
            [IO.File]::WriteAllText($path,$prefix + "x,,1`r`n",$encoding)
            Write-AuditOverlay $path @($item) "$path.out"
            $expected = $encoding.GetBytes($prefix + "Success and Failure,,3`r`n")
            [IO.File]::ReadAllBytes("$path.out") -join ',' | Should -Be ($expected -join ',')
            (Read-AuditMap "$path.out")[$item.guid] | Should -Be 3
        }
    }

    Describe 'Lockout intervals' {
        It 'keeps TIMEQ_FOREVER as -1 in the restore template' {
            $values = ConvertFrom-LockoutInterval -Duration -1 -Window 1800
            $values.LockoutDuration | Should -BeExactly '-1'
            $values.ResetLockoutCount | Should -BeExactly '30'
            $values.LockoutBadCount = '5'
            $item = [pscustomobject]@{section='System Access'; name='LockoutBadCount'}
            @(Get-SecurityTemplate @($item) $values) | Should -Contain 'LockoutDuration = -1'
            (ConvertFrom-LockoutInterval 1200 900).LockoutDuration | Should -Be '20'
            { ConvertFrom-LockoutInterval 61 900 } | Should -Throw
        }
    }
}
