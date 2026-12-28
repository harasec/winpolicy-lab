# Turn this server into the first domain controller of a throwaway forest. Reboot it afterwards.
[CmdletBinding()]
param([string]$Domain = 'lab.test')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
[void](Install-WindowsFeature AD-Domain-Services,DNS,GPMC -IncludeManagementTools)

# Nobody needs this password, because the server is deleted after the session.
$bytes = [byte[]]::new(24)
$random = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $random.GetBytes($bytes) } finally { $random.Dispose() }
$password = [Security.SecureString]::new()
foreach ($char in ([Convert]::ToBase64String($bytes) + 'aA1!').ToCharArray()) { $password.AppendChar($char) }

# This account becomes the domain administrator. A new forest refuses it if it may have no password.
$administrator = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' }
Set-LocalUser -InputObject $administrator -Password $password
net.exe user $administrator.Name /passwordreq:yes | Out-Null
if ($LASTEXITCODE -ne 0) { throw "net user failed ($LASTEXITCODE)" }

$options = @{
    DomainName = $Domain
    DomainNetbiosName = $Domain.Split('.')[0].ToUpperInvariant()
    SafeModeAdministratorPassword = $password
    InstallDns = $true
    NoRebootOnCompletion = $true
    Force = $true
}
$result = Install-ADDSForest @options
if ($result.Status -ne 'Success') { throw "The forest was not created: $($result.Message)" }
# Until the restart, Windows still calls this server a stand-alone one. The file tells domain.sh not to promote it again.
[void](New-Item -ItemType File C:\lab-promoted -Force)
"Forest $Domain starts at the next boot"
