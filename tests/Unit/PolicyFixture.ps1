function ConvertFrom-FixtureText($Text) {
    [regex]::Replace($Text, '\\([\\0rn])', {
        param($Match)
        @{'\0'="`0"; '\r'="`r"; '\n'="`n"; '\\'='\'}[$Match.Value]
    })
}

function Write-FixturePol($Path, $Lines) {
    $writer = [IO.BinaryWriter]::new([IO.File]::Create($Path))
    $utf = [Text.Encoding]::Unicode
    try {
        $writer.Write([byte[]](80,82,101,103,1,0,0,0))
        $rows = @($Lines | Where-Object { $_ -ne $null })
        for ($i=0; $i -lt $rows.Count; $i+=4) {
            $key = $rows[$i+1]
            $name = $rows[$i+2]
            $action = $rows[$i+3]
            switch -Regex ($action) {
                '^DWORD:(\d+)$' { $kind=4; $bytes=[BitConverter]::GetBytes([uint32]$Matches[1]) }
                '^(SZ|EXSZ):(.*)$' { $kind=@{SZ=1;EXSZ=2}[$Matches[1]]; $bytes=$utf.GetBytes((ConvertFrom-FixtureText $Matches[2]) + "`0") }
                '^MULTISZ:(.*)$' { $kind=7; $bytes=$utf.GetBytes((ConvertFrom-FixtureText $Matches[1]) + "`0`0") }
                '^DELETE$' { $name="**del.$name"; $kind=1; $bytes=[byte[]](0,0) }
                '^DELETEALLVALUES$' { $name='**delvals.'; $kind=1; $bytes=[byte[]](0,0) }
                '^EMPTY$' { $kind=0; $bytes=[byte[]]@() }
                '^BINARY$' { $kind=3; $bytes=[byte[]](93,0,255) }
                default { throw "Unexpected fixture action $action" }
            }
            $writer.Write($utf.GetBytes("[$key`0;$name`0;"))
            $writer.Write([uint32]$kind)
            $writer.Write([uint16]59)
            $writer.Write([uint32]$bytes.Length)
            $writer.Write([uint16]59)
            $writer.Write($bytes)
            $writer.Write([uint16]93)
        }
    } finally { $writer.Dispose() }
}

function Write-FixtureDefinition($Items) {
    ConvertTo-Json -InputObject @($Items) -Depth 5 |
        Set-Content -LiteralPath $script:def -Encoding UTF8
}
function Get-FixtureInf {
    @(
        '[System Access]'
        "MinimumPasswordLength = $($script:sim.minimum)"
        "LockoutBadCount = $($script:sim.lockout)"
        'ResetLockoutCount = 30'
        'LockoutDuration = 30'
        'NewGuestName = "{0}"' -f $script:sim.guest
        '[Privilege Rights]'
        'SeChangeNotifyPrivilege = *S-1-1-0'
        foreach ($name in $script:sim.rights.Keys) {
            if ($script:sim.rights[$name]) { "$name = $($script:sim.rights[$name])" }
        }
        '[Registry Values]'
        if ($script:sim.lsa) {
            "MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel=4,$($script:sim.lsa)"
        }
    )
}
function Get-FixtureCsv {
    'a,b,c,d,e,f,g'
    foreach ($item in $script:items | Where-Object type -eq audit) {
        'host,opaque,"name,translated",{0},label,,{1}' -f $item.guid,$script:sim.audit[$item.guid]
    }
    'host,opaque,other,{0CCE9216-69AE-11D9-BED3-505054503030},label,,3'
    'host,S-1-1-0,user,{0CCE922B-69AE-11D9-BED3-505054503030},label,exclude,7'
    'host,,option,,,,1'
}
function Invoke-FixtureNative($Program,$Arguments) {
    $op = $Arguments[0]
    switch ($op) {
        '/export' {
            $Arguments -join ' ' | Should -Match '/areas SECURITYPOLICY USER_RIGHTS /log'
            [IO.File]::WriteAllLines($Arguments[2],[string[]](Get-FixtureInf),[Text.Encoding]::Unicode)
        }
        '/backup' { [IO.File]::WriteAllLines($Arguments[1].Substring(6),[string[]](Get-FixtureCsv),[Text.Encoding]::Unicode) }
        '/restore' {
            $script:sim.audit = Read-AuditMap $Arguments[1].Substring(6)
        }
        '/r' {
            $Arguments[2] | Should -Be '/w'
            $inputLines = @(Get-Content -LiteralPath $Arguments[1] -Encoding Unicode | Where-Object { $_ })
            $inputLines | Should -Not -Contain 'CLEAR'
            Write-FixturePol $Arguments[3] $inputLines
        }
        '/force' { $script:sim.calls += 'refresh' }
        default {
            if (!(Test-Path "$script:backup/state.xml")) { throw 'Missing backup' }
            $script:sim.calls += $op
            $lines = @(Get-Content -LiteralPath $Arguments[1] -Encoding Unicode)
            if ($op -eq '/t') {
                $script:sim.text = $lines
                $data = @($lines | Where-Object { $_ })
                for ($i=0; $i -lt $data.Count; $i+=4) {
                    $action = $data[$i+3]
                    if ($action -eq 'CLEAR') {
                        $rows = $script:sim.pol
                        $script:sim.pol = @(for ($j=0; $j -lt $rows.Count; $j+=4) {
                            if (!(Test-PolicyKey $rows[$j+1] $data[$i+1])) { $rows[$j..($j+3)] }
                        })
                        continue
                    }
                    $script:sim.pol += $data[$i..($i+3)]
                    if ($action -eq 'DELETEALLVALUES') {
                        foreach ($item in $script:items | Where-Object { $_.key -eq $data[$i+1] }) {
                            $script:sim.registry.Remove($item.name)
                        }
                    } elseif ($action -eq 'DELETE' -and ($script:items | Where-Object {
                        $_.key -eq $data[$i+1] -and $_.name -eq $data[$i+2]
                    })) {
                        $script:sim.registry.Remove($data[$i+2])
                    } elseif ($action -match '^(SZ|EXSZ|MULTISZ):(.*)$') {
                        $kind = @{SZ='String';EXSZ='ExpandString';MULTISZ='MultiString'}[$Matches[1]]
                        $value = ConvertFrom-FixtureText $Matches[2]
                        if ($kind -eq 'MultiString') { $value = $value.Split([char]0,[StringSplitOptions]::RemoveEmptyEntries) }
                        $script:sim.registry[$data[$i+2]] = [pscustomobject]@{
                            Exists=$true; Kind=$kind; Value=$value; Key=$data[$i+1]
                        }
                    } elseif ($action -match '^DWORD:(\d+)$') {
                        $script:sim.registry[$data[$i+2]] = [pscustomobject]@{
                            Exists=$true; Kind='DWord'; Value=[int]$Matches[1]; Key=$data[$i+1]
                        }
                    }
                }
                Write-FixturePol "$script:dir/Machine/registry.pol" $script:sim.pol
            } elseif ($op -eq '/s') {
                $script:sim.inf = $lines
                foreach ($line in $lines) {
                    if ($line -match '^NewGuestName = "(.*)"$') { $script:sim.guest=$Matches[1] }
                    if ($line -match '^(Se\w+) =\s*(.*)$') { $script:sim.rights[$Matches[1]]=$Matches[2] }
                    if ($line -match '^MinimumPasswordLength\s*=\s*(\d+)') { $script:sim.minimum=[int]$Matches[1] }
                    if ($line -match '^LockoutBadCount\s*=\s*(\d+)') { $script:sim.lockout=[int]$Matches[1] }
                    if ($line -match 'LmCompatibilityLevel\s*=\s*4,(\d+)') {
                        $script:sim.lsa=[int]$Matches[1]
                        $script:sim.registry.LmCompatibilityLevel = [pscustomobject]@{
                            Exists=$true; Kind='DWord'; Value=$script:sim.lsa
                        }
                    }
                }
            } elseif ($op -eq '/ac') {
                $Arguments[2] | Should -Be '/e'
                $Arguments[3] | Should -Be 'audit'
                $script:sim.csv = $lines
                $script:sim.audit = Read-AuditMap $Arguments[1]
            } else { throw "Unexpected $op" }
        }
    }
}
