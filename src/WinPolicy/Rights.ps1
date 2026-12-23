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

function Format-RightAssignment {
    param($Name, $Members)
    $entries = foreach ($member in $Members) {
        if ($member -match $script:sidPattern) { "*$member" }
        else { $member }
    }
    ("$Name = " + ($entries -join ',')).TrimEnd()
}
