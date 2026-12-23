# Group Policy runs the handlers that a GPO lists. Each pairs with the editor for its settings.
$script:registryExtension, $script:securityExtension, $script:auditExtension = $script:builtInExtensions
$script:gpoSource = '\\dc01.contoso.test\sysvol\contoso.test\Policies'
$script:templateEditors = @{
    Machine = '{D02B1F72-3407-48AE-BA88-E8213C6761F1}'
    User = '{D02B1F73-3407-48AE-BA88-E8213C6761F1}'
}
$script:gpoFiles = @{
    Pol = 'registry.pol'
    Inf = 'microsoft\windows nt\SecEdit\GptTmpl.inf'
    Audit = 'microsoft\windows nt\Audit\audit.csv'
}
# Import keeps the permissions of the target GPO, but the format needs a descriptor. This one lets
# Authenticated Users apply the policy, and SYSTEM and the creator edit it.
$script:gpoDescriptor = '01 00 04 9c 00 00 00 00 00 00 00 00 00 00 00 00 14 00 00 00 04 00 80 00 05 00 00 00 ' +
    '05 02 28 00 00 01 00 00 01 00 00 00 8f fd ac ed b3 ff d1 11 b4 1d 00 a0 c9 68 f9 39 01 01 00 00 00 00 00 05 0b 00 00 00 ' +
    '00 02 14 00 94 00 02 00 01 01 00 00 00 00 00 05 09 00 00 00 ' +
    '00 02 14 00 94 00 02 00 01 01 00 00 00 00 00 05 0b 00 00 00 ' +
    '00 02 14 00 ff 00 0f 00 01 01 00 00 00 00 00 05 12 00 00 00 ' +
    '00 0a 14 00 ff 00 0f 00 01 01 00 00 00 00 00 03 00 00 00 00'

function Write-RegistryPol {
    param($Path, $Items)
    $unicode = [Text.Encoding]::Unicode
    $stream = [IO.MemoryStream]::new()
    $writer = [IO.BinaryWriter]::new($stream)
    try {
        $writer.Write([uint32]0x67655250)
        $writer.Write([uint32]1)
        foreach ($item in $Items) {
            $name = $item.name
            if ($item.absent) {
                $name = "**del.$name"
                $type = 1
                $data = $unicode.GetBytes(" `0")
            } elseif ($item.kind -eq 'DWORD') {
                $type = 4
                $data = [BitConverter]::GetBytes([uint32]$item.value)
            } else {
                $type = @{SZ=1; EXPAND_SZ=2; MULTI_SZ=7}[$item.kind]
                $end = if ($type -eq 7) { "`0`0" } else { "`0" }
                $data = $unicode.GetBytes(($item.value -join "`0") + $end)
            }
            $writer.Write($unicode.GetBytes("[$($item.key)`0;$name`0;"))
            $writer.Write([uint32]$type)
            $writer.Write($unicode.GetBytes(';'))
            $writer.Write([uint32]$data.Length)
            $writer.Write($unicode.GetBytes(';'))
            $writer.Write([byte[]]$data)
            $writer.Write($unicode.GetBytes(']'))
        }
        [IO.File]::WriteAllBytes($Path, $stream.ToArray())
    } finally { $writer.Dispose() }
}

function Get-AuditPolicyText {
    param($Items)
    'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value'
    foreach ($item in $Items) {
        # Clients ignore this name and use the GUID. ASCII reads the same in every code page.
        $name = ($item.description -replace '[^\x20-\x7e]|[,"]',' ').Trim()
        if (!$name) { $name = $item.id }
        ",System,$name,$($item.guid),$($script:auditLabels[$item.value]),,$($item.value)"
    }
}

function Get-GpoExtension {
    param($Items, $Side)
    $editors = @{}
    foreach ($item in $Items) {
        if ($item.type -eq 'registry') {
            $editors[$script:registryExtension] = $script:templateEditors[$Side]
            if ($item.clientExtension) {
                $editors[$item.clientExtension.ToUpperInvariant()] = $script:templateEditors[$Side]
            }
        } elseif ($item.type -eq 'audit') {
            $editors[$script:auditExtension] = '{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}'
        } else { $editors[$script:securityExtension] = '{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}' }
    }
    if (!$editors.Count) { return "<${Side}ExtensionGuids/>" }
    # Group Policy expects the list in ascending order.
    $list = -join ($editors.Keys | Sort-Object | ForEach-Object { "[$_$($editors[$_])]" })
    "<${Side}ExtensionGuids><![CDATA[$list]]></${Side}ExtensionGuids>"
}

function Format-GpoObject {
    param($Kind, $Side, $Path, $GpoId, $Attribute)
    $root = @{Machine='MACH'; User='USER'}[$Side]
    '<FSObject{0} bkp:Path="%GPO_{1}_FSPATH%\{2}" bkp:SourceExpandedPath="{3}\{4}\{2}"{5} bkp:Location="DomainSysvol\GPO\{4}\{2}"/>' -f
        $Kind,$root,$Path,"$script:gpoSource\$GpoId",$Side,$Attribute
}

function Get-GpoDescription {
    param($Name, $GpoId, $Computer, $User)
    $registry = @(
        if ($Computer.type -contains 'registry') { Format-GpoObject File Machine $script:gpoFiles.Pol $GpoId }
        if ($User.Count) { Format-GpoObject File User $script:gpoFiles.Pol $GpoId }
        "<FSObjectFile bkp:Path=`"%GPO_FSPATH%\Adm\*.*`" bkp:SourceExpandedPath=`"$script:gpoSource\$GpoId\Adm\*.*`"/>"
    )
    $other = @()
    $security = ''
    if ($Computer | Where-Object { $_.type -in 'security','right' }) {
        $file = Format-GpoObject File Machine $script:gpoFiles.Inf $GpoId ' bkp:ReEvaluateFunction="SecurityValidateSettings"'
        $security = "<GroupPolicyExtension bkp:ID=`"$script:securityExtension`" bkp:DescName=`"Security`">$file</GroupPolicyExtension>"
        $other += Format-GpoObject Dir Machine 'microsoft\windows nt\SecEdit' $GpoId
    }
    if ($Computer.type -contains 'audit') {
        $other += Format-GpoObject Dir Machine 'microsoft\windows nt\Audit' $GpoId
        $other += Format-GpoObject File Machine $script:gpoFiles.Audit $GpoId
    }
    if ($other.Count) {
        $parents = foreach ($path in 'microsoft','microsoft\windows nt') { Format-GpoObject Dir Machine $path $GpoId }
        # Backups made by Windows list files without a dedicated handler under this ID.
        $other = @('<GroupPolicyExtension bkp:ID="{F15C46CD-82A0-4C2D-A210-5D0D3182A418}" bkp:DescName="Unknown Extension">') +
            $parents + $other + '</GroupPolicyExtension>'
    }
    @"
<?xml version="1.0" encoding="utf-8"?>
<GroupPolicyBackupScheme bkp:version="2.0" bkp:type="GroupPolicyBackupTemplate" xmlns:bkp="http://www.microsoft.com/GroupPolicy/GPOOperations" xmlns="http://www.microsoft.com/GroupPolicy/GPOOperations">
<GroupPolicyObject><SecurityGroups/><FilePaths/><GroupPolicyCoreSettings><ID><![CDATA[$GpoId]]></ID><Domain><![CDATA[contoso.test]]></Domain><SecurityDescriptor>$script:gpoDescriptor</SecurityDescriptor><DisplayName><![CDATA[$Name]]></DisplayName><Options><![CDATA[0]]></Options><UserVersionNumber><![CDATA[65537]]></UserVersionNumber><MachineVersionNumber><![CDATA[65537]]></MachineVersionNumber>$(Get-GpoExtension $Computer Machine)$(Get-GpoExtension $User User)<WMIFilter/></GroupPolicyCoreSettings>
<GroupPolicyExtension bkp:ID="$script:registryExtension" bkp:DescName="Registry">
$($registry -join "`r`n")
</GroupPolicyExtension>
$security
$($other -join "`r`n")
</GroupPolicyObject>
</GroupPolicyBackupScheme>
"@
}

function Get-GpoInformation {
    param($Name, $GpoId, $BackupId)
    $time = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
    '<BackupInst xmlns="http://www.microsoft.com/GroupPolicy/GPOOperations/Manifest">' +
        "<GPOGuid><![CDATA[$GpoId]]></GPOGuid><GPODomain><![CDATA[contoso.test]]></GPODomain>" +
        "<GPODomainGuid><![CDATA[{$([guid]::NewGuid())}]]></GPODomainGuid>" +
        "<GPODomainController><![CDATA[dc01.contoso.test]]></GPODomainController>" +
        "<BackupTime><![CDATA[$time]]></BackupTime><ID><![CDATA[$BackupId]]></ID>" +
        "<Comment><![CDATA[]]></Comment><GPODisplayName><![CDATA[$Name]]></GPODisplayName></BackupInst>"
}

function Write-GpoContent {
    param($Path, $Computer, $User)
    foreach ($side in 'Machine','User') { [void][IO.Directory]::CreateDirectory("$Path/$side") }
    $registry = @($Computer | Where-Object type -eq registry)
    $security = @($Computer | Where-Object { $_.type -in 'security','right' })
    $audit = @($Computer | Where-Object type -eq audit)
    if ($registry.Count) { Write-RegistryPol "$Path/Machine/$($script:gpoFiles.Pol)" $registry }
    if ($User.Count) { Write-RegistryPol "$Path/User/$($script:gpoFiles.Pol)" $User }
    if ($security.Count) {
        $file = "$Path/Machine/$($script:gpoFiles.Inf)".Replace('\','/')
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($file))
        # A GPO replaces the whole assignment, so there is no current one to extend.
        Write-UnicodePolicy $file @(Get-SecurityTemplate $security -Current @{Rights=@{}})
    }
    if ($audit.Count) {
        $file = "$Path/Machine/$($script:gpoFiles.Audit)".Replace('\','/')
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($file))
        [IO.File]::WriteAllText($file, (@(Get-AuditPolicyText $audit) -join "`r`n") + "`r`n")
    }
}
