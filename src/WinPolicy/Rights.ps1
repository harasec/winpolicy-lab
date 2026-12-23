# A typo would otherwise match an empty assignment when secedit omits a right.
$script:knownRights = @(
    'SeNetworkLogonRight','SeBatchLogonRight','SeServiceLogonRight',
    'SeInteractiveLogonRight','SeRemoteInteractiveLogonRight',
    'SeDenyNetworkLogonRight','SeDenyBatchLogonRight','SeDenyServiceLogonRight',
    'SeDenyInteractiveLogonRight','SeDenyRemoteInteractiveLogonRight',
    'SeAssignPrimaryTokenPrivilege','SeAuditPrivilege','SeBackupPrivilege','SeChangeNotifyPrivilege',
    'SeCreateGlobalPrivilege','SeCreatePagefilePrivilege','SeCreatePermanentPrivilege',
    'SeCreateSymbolicLinkPrivilege','SeCreateTokenPrivilege','SeDebugPrivilege',
    'SeDelegateSessionUserImpersonatePrivilege','SeEnableDelegationPrivilege','SeImpersonatePrivilege',
    'SeIncreaseBasePriorityPrivilege','SeIncreaseQuotaPrivilege','SeIncreaseWorkingSetPrivilege',
    'SeLoadDriverPrivilege','SeLockMemoryPrivilege','SeMachineAccountPrivilege','SeManageVolumePrivilege',
    'SeProfileSingleProcessPrivilege','SeRelabelPrivilege','SeRemoteShutdownPrivilege','SeRestorePrivilege',
    'SeSecurityPrivilege','SeShutdownPrivilege','SeSyncAgentPrivilege','SeSystemEnvironmentPrivilege',
    'SeSystemProfilePrivilege','SeSystemtimePrivilege','SeTakeOwnershipPrivilege','SeTcbPrivilege',
    'SeTimeZonePrivilege','SeTrustedCredManAccessPrivilege','SeUndockPrivilege','SeUnsolicitedInputPrivilege'
)
$script:sidPattern = '\AS-1-[0-9]+(-[0-9]+)+\z'

function Resolve-AccountSid {
    param([string]$Name)
    [Security.Principal.NTAccount]::new($Name).Translate([Security.Principal.SecurityIdentifier]).Value
}

function ConvertFrom-RightAssignment {
    param([string]$Text)
    foreach ($part in $Text.Split(',')) {
        $name = $part.Trim()
        if (!$name) { continue }
        if ($name.StartsWith('*')) { $name.Substring(1) }
        else {
            try { Resolve-AccountSid $name }
            catch { $name }
        }
    }
}

function Get-RightAssignment {
    param($Security, $Name)
    if ($Security.Rights.ContainsKey($Name)) { $Security.Rights[$Name] }
}

function Assert-ResolvedMember {
    param($Members, $Name)
    foreach ($member in $Members) {
        if ($member -notmatch $script:sidPattern) { throw "Cannot resolve '$member', assigned to $Name." }
    }
}

function Get-ResolvedRight {
    param($Items, $Security)
    # The export lists local accounts by name. Save SIDs, because a name can be reassigned before a restore.
    $rights = @{}
    foreach ($item in $Items | Where-Object type -eq right) {
        $members = @(Get-RightAssignment $Security $item.name)
        Assert-ResolvedMember $members $item.name
        $rights[$item.name] = $members
    }
    $rights
}

function Import-SavedRight {
    param($Items, $Saved)
    $rights = @{}
    foreach ($item in $Items | Where-Object type -eq right) {
        if (!$Saved -or !$Saved.ContainsKey($item.name)) { throw "Missing saved assignment of $($item.name)." }
        $rights[$item.name] = @($Saved[$item.name])
    }
    $rights
}

function Assert-RightChange {
    param($Items, $Results)
    # Administrators, Everyone, Authenticated Users and Users each cover every administrator.
    $administrators = 'S-1-5-32-544'
    $covering = @($administrators,'S-1-1-0','S-1-5-11','S-1-5-32-545')
    # Local accounts, and local accounts in Administrators.
    $local = @('S-1-5-113','S-1-5-114')
    foreach ($item in $Items | Where-Object type -eq right) {
        $name = $item.name
        $current = @(($Results | Where-Object Id -eq $item.id).Actual)
        # Fail here rather than after the backup directory exists.
        Assert-ResolvedMember $current $name
        $members = @($item.value)
        if ($item.accept.include) { $members += $current }
        if ($name -in 'SeInteractiveLogonRight','SeNetworkLogonRight','SeRemoteInteractiveLogonRight') {
            if ($administrators -notin $members) {
                throw "Refusing to apply $name for $($item.id): list Administrators ($administrators) explicitly."
            }
        } elseif ($name -in 'SeDenyInteractiveLogonRight','SeDenyNetworkLogonRight','SeDenyRemoteInteractiveLogonRight') {
            $refused = $covering
            if ($name -eq 'SeDenyInteractiveLogonRight') { $refused += $local }
            $blocked = @($members | Where-Object { $_ -in $refused })
            if ($blocked.Count) {
                throw "Refusing to apply $name for $($item.id): $($blocked -join ', ') includes administrators."
            }
            if ($members | Where-Object { $_ -in $local }) {
                Write-Warning "$name for $($item.id) denies remote logon to local administrators."
            }
        }
    }
}

function Format-RightAssignment {
    param($Name, $Members)
    $entries = foreach ($member in $Members) {
        if ($member -match $script:sidPattern) { "*$member" }
        else { $member }
    }
    ("$Name = " + ($entries -join ',')).TrimEnd()
}
