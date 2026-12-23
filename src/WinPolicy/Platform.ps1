function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } finally { $identity.Dispose() }
}

function Import-NetApi {
    # A loaded type cannot be redefined, so change its name whenever its members change.
    if ('WinPolicy.NetworkApiV2' -as [type]) { return }
    Add-Type -Namespace WinPolicy -Name NetworkApiV2 -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("Netapi32.dll")]
public static extern int NetUserModalsGet(System.IntPtr server, int level, out System.IntPtr buffer);
[System.Runtime.InteropServices.DllImport("Netapi32.dll")]
public static extern int NetUserModalsSet(System.IntPtr server, int level, System.IntPtr buffer, System.IntPtr error);
[System.Runtime.InteropServices.DllImport("Netapi32.dll")]
public static extern int NetGetJoinInformation(System.IntPtr server, out System.IntPtr name, out int status);
[System.Runtime.InteropServices.DllImport("Netapi32.dll")]
public static extern int NetApiBufferFree(System.IntPtr buffer);
'@
}

function Get-JoinStatus {
    Import-NetApi
    $name = [IntPtr]::Zero
    $status = 0
    $code = [WinPolicy.NetworkApiV2]::NetGetJoinInformation([IntPtr]::Zero,[ref]$name,[ref]$status)
    if ($code -ne 0) { throw "NetGetJoinInformation failed ($code)" }
    [void][WinPolicy.NetworkApiV2]::NetApiBufferFree($name)
    $status
}

function Test-DomainMember {
    # Win32_ComputerSystem fails in the session of an account that this module has just renamed,
    # which would block the restore. The join status needs no account lookup. 3 means a domain.
    (Get-JoinStatus) -eq 3
}

function Test-64BitProcess {
    [Environment]::Is64BitProcess
}

function Get-MachineIdentity {
    $guid = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction Stop
    $name = [Environment]::MachineName
    if ([string]::IsNullOrWhiteSpace($guid) -or [string]::IsNullOrWhiteSpace($name)) {
        throw 'Missing machine identity.'
    }
    @{MachineGuid=$guid; ComputerName=$name}
}

function Confirm-Environment {
    if (!(Test-Administrator)) { throw 'Run as administrator.' }
    if (!(Test-64BitProcess)) { throw 'Run in a 64-bit PowerShell process.' }
    if (Test-DomainMember) { Write-Warning 'Domain GPOs take precedence over local policy.' }
}

function Get-PolicyRoot {
    Join-Path $env:SystemRoot 'System32/GroupPolicy'
}

function Invoke-Native {
    param([string]$Program, [string[]]$Arguments)
    if (![IO.Path]::IsPathRooted($Program)) {
        $Program = Join-Path $env:SystemRoot "System32/$Program"
    }
    # LGPO.exe reports progress on stderr. Some 5.1 hosts turn that into error
    # records, so only the exit code decides whether the call failed.
    $ErrorActionPreference = 'Continue'
    $records = @(& $Program @Arguments 2>&1)
    $code = $LASTEXITCODE
    if ($code -ne 0) { throw "$Program failed ($code) $($records -join ' ')" }
    $records | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] }
}

function Confirm-Lgpo {
    param($Path)
    $expected = '0c97f29543418b30340c4ff5d930d31e6196dd59c2cc74b6b890fa7b90c910c7'
    if ([IO.Path]::GetExtension($Path) -ne '.exe' -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash -ne $expected) {
        throw "LGPO SHA256 mismatch: $Path"
    }
}

function Invoke-Lgpo {
    param($Path, [string[]]$Arguments)
    Confirm-Lgpo $Path
    Invoke-Native $Path $Arguments
}

function Get-UserHiveName {
    [Microsoft.Win32.Registry]::Users.GetSubKeyNames()
}

function Read-RawValue {
    param($Item, [string]$UserSid)
    if ($UserSid) { $key = [Microsoft.Win32.Registry]::Users.OpenSubKey("$UserSid\$($Item.key)") }
    else { $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Item.key) }
    try {
        if ($key -and $key.GetValueNames() -contains $Item.name) {
            $kind = $key.GetValueKind($Item.name).ToString()
            $value = $key.GetValue($Item.name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($null -eq $value) { throw "Unsupported registry value: $($Item.id)" }
            return [pscustomobject]@{Exists=$true; Kind=$kind; Value=$value}
        }
        [pscustomobject]@{Exists=$false; Kind=$null; Value=$null}
    } finally { if ($key) { $key.Dispose() } }
}

function Write-RawValue {
    param($Item, $State)
    $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($Item.key)
    try {
        if (!$State.Exists) {
            $key.DeleteValue($Item.name, $false)
            return
        }
        $value = $State.Value
        switch ($State.Kind) {
            'MultiString' { $value = [string[]]$value }
            'Binary' { $value = [byte[]]$value }
            'None' { $value = [byte[]]$value }
        }
        $key.SetValue($Item.name, $value, [Microsoft.Win32.RegistryValueKind]$State.Kind)
    } finally { $key.Dispose() }
}

# With lockout disabled, secedit may omit the two time intervals.
function Read-LockoutInterval {
    Import-NetApi
    $buffer = [IntPtr]::Zero
    $status = [WinPolicy.NetworkApiV2]::NetUserModalsGet([IntPtr]::Zero,3,[ref]$buffer)
    if ($status -ne 0) { throw "NetUserModalsGet failed ($status)" }
    try {
        $duration = [Runtime.InteropServices.Marshal]::ReadInt32($buffer,0)
        $window = [Runtime.InteropServices.Marshal]::ReadInt32($buffer,4)
        ConvertFrom-LockoutInterval $duration $window
    } finally { [void][WinPolicy.NetworkApiV2]::NetApiBufferFree($buffer) }
}

function Write-LockoutInterval {
    param([int]$Duration, [int]$Window)
    $seconds = ConvertTo-LockoutInterval $Duration $Window
    Import-NetApi
    $buffer = [IntPtr]::Zero
    $status = [WinPolicy.NetworkApiV2]::NetUserModalsGet([IntPtr]::Zero,3,[ref]$buffer)
    if ($status -ne 0) { throw "NetUserModalsGet failed ($status)" }
    try {
        # Leave the threshold in the third DWORD untouched.
        [Runtime.InteropServices.Marshal]::WriteInt32($buffer,0,$seconds.Duration)
        [Runtime.InteropServices.Marshal]::WriteInt32($buffer,4,$seconds.Window)
        $status = [WinPolicy.NetworkApiV2]::NetUserModalsSet([IntPtr]::Zero,3,$buffer,[IntPtr]::Zero)
        if ($status -ne 0) { throw "NetUserModalsSet failed ($status)" }
    } finally { [void][WinPolicy.NetworkApiV2]::NetApiBufferFree($buffer) }
}

function ConvertTo-LockoutInterval {
    param([int]$Duration, [int]$Window)
    if ($Duration -lt -1 -or $Window -lt 0) { throw 'Invalid lockout intervals.' }
    if ($Duration -ne -1) { $Duration = $Duration * 60 }
    @{Duration=$Duration; Window=[int]($Window * 60)}
}

function ConvertFrom-LockoutInterval {
    param([int]$Duration, [int]$Window)
    if (($Duration -ne -1 -and $Duration % 60) -or $Window % 60) {
        throw 'Lockout intervals must be whole minutes.'
    }
    if ($Duration -ne -1) { $Duration = $Duration / 60 }
    @{LockoutDuration=[string]$Duration; ResetLockoutCount=[string]($Window/60)}
}
