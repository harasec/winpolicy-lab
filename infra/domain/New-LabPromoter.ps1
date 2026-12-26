# Create a domain administrator that lives only while the second domain controller is promoted, or remove it.
[CmdletBinding()]
param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Systems Manager mixes warnings into the output, which the caller reads as JSON.
$WarningPreference = 'SilentlyContinue'
$env:ADPS_LoadDefaultDrive = 0
$name = 'labpromoter'
Get-ADUser -Server localhost -Filter "SamAccountName -eq '$name'" | Remove-ADUser -Server localhost -Confirm:$false
if ($Remove) { "$name does not exist any more"; return }

$bytes = [byte[]]::new(24)
$random = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $random.GetBytes($bytes) } finally { $random.Dispose() }
$secret = [Convert]::ToBase64String($bytes) + 'aA1+'
$password = [Security.SecureString]::new()
foreach ($char in $secret.ToCharArray()) { $password.AppendChar($char) }
New-ADUser -Server localhost -Name $name -SamAccountName $name -AccountPassword $password -Enabled $true
Add-ADGroupMember -Server localhost -Identity "$((Get-ADDomain -Server localhost).DomainSID)-512" -Members $name
ConvertTo-Json -Compress -InputObject @{account=$name; secret=$secret}
