# Turn this server into the first domain controller of a throwaway forest. Reboot it afterwards.
[CmdletBinding()]
param([string]$Domain = 'lab.test')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[void](Install-WindowsFeature AD-Domain-Services,DNS,GPMC -IncludeManagementTools)

# Nobody needs the recovery password, because the server is deleted after the session.
$bytes = [byte[]]::new(24)
$random = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $random.GetBytes($bytes) } finally { $random.Dispose() }
$recovery = [Security.SecureString]::new()
foreach ($char in ([Convert]::ToBase64String($bytes) + 'aA1!').ToCharArray()) { $recovery.AppendChar($char) }

$options = @{
    DomainName = $Domain
    DomainNetbiosName = $Domain.Split('.')[0].ToUpperInvariant()
    SafeModeAdministratorPassword = $recovery
    InstallDns = $true
    NoRebootOnCompletion = $true
    Force = $true
    WarningAction = 'SilentlyContinue'
}
$result = Install-ADDSForest @options
if ($result.Status -ne 'Success') { throw "The forest was not created: $($result.Message)" }
"Forest $Domain is ready to start"
