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
