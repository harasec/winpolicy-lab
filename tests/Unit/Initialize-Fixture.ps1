$script:dir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
[void][IO.Directory]::CreateDirectory($script:dir)
$script:items = @(Read-Definition "$((Get-Module WinPolicy).ModuleBase)/../../policies/baseline.json")
$script:def = Join-Path $script:dir 'fixture.json'
Write-FixtureDefinition $script:items
$script:backup = Join-Path $script:dir 'save'
$script:exe = Join-Path $script:dir 'LGPO.exe'
Set-Content $script:exe 'stub'
$options = @{BackupPath=$script:backup; LgpoPath=$script:exe}
$script:sim = @{
    guest='Guest'; rights=@{}; minimum=8; lockout=0; audit=@{}; registry=@{}; calls=@()
    admin=$true; domain=$false; lsa=$null; pol=@()
}
foreach ($item in $script:items | Where-Object type -eq audit) {
    $script:sim.audit[$item.guid] = 0
}
Mock Read-LockoutInterval { @{LockoutDuration='30'; ResetLockoutCount='30'} }
Mock Get-PolicyRoot { $script:dir }
Mock Test-64BitProcess { $true }
Mock Get-MachineIdentity { @{MachineGuid='machine-1'; ComputerName='host'} }
Mock Test-Administrator { $script:sim.admin }
Mock Test-DomainMember { $script:sim.domain }
Mock Get-FileHash {
    [pscustomobject]@{Hash='0c97f29543418b30340c4ff5d930d31e6196dd59c2cc74b6b890fa7b90c910c7'}
} -ParameterFilter { $LiteralPath -eq $script:exe }
Mock Read-RawValue {
    if ($UserSid) { return $script:sim.hives[$UserSid] }
    $found = $script:sim.registry[$Item.name]
    # Values written through a policy tool remember their key. Seeded values match any key.
    if ($found -and (!$found.Key -or $found.Key -eq $Item.key)) { return $found }
    [pscustomobject]@{Exists=$false; Kind=$null; Value=$null}
}
Mock Write-RawValue {
    $script:sim.registry[$Item.name] = @{Exists=$State.Exists; Kind=$State.Kind; Value=$State.Value; Key=$Item.key}
}
Mock Invoke-Native { Invoke-FixtureNative $Program $Arguments }
[void][IO.Directory]::CreateDirectory("$script:dir/Machine")
