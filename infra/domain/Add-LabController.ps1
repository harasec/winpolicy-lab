# Turn this member of the lab domain into another domain controller. Reboot it afterwards.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Account,
    [Parameter(Mandatory)][string]$Secret
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
[void](Install-WindowsFeature AD-Domain-Services,DNS,GPMC -IncludeManagementTools)
$domain = (Get-CimInstance Win32_ComputerSystem).Domain
$password = [Security.SecureString]::new()
foreach ($char in $Secret.ToCharArray()) { $password.AppendChar($char) }
$options = @{
    DomainName = $domain
    Credential = [Management.Automation.PSCredential]::new("$Account@$domain",$password)
    # Nobody needs this password, because the server is deleted after the session.
    SafeModeAdministratorPassword = $password
    InstallDns = $true
    CreateDnsDelegation = $false
    NoRebootOnCompletion = $true
    Force = $true
}
$result = Install-ADDSDomainController @options
if ($result.Status -ne 'Success') { throw "The server was not promoted: $($result.Message)" }
# Until the restart, Windows still calls this server a member. The file tells domain.sh not to join it again.
[void](New-Item -ItemType File C:\lab-promoted -Force)

# The security groups block the root servers, as on the first domain controller.
Set-DnsServerForwarder -IPAddress 169.254.169.253
"$env:COMPUTERNAME becomes a domain controller of $domain at the next start"
