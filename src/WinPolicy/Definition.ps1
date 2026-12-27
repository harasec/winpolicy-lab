$script:guidPattern = '\{[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}'
$script:lockoutKeys = @('LockoutBadCount','ResetLockoutCount','LockoutDuration')
# The names and subcategories that secedit and auditpol list on Windows Server 2022.
$script:accountTexts = @('NewAdministratorName','NewGuestName')
$script:accountNumbers = $script:lockoutKeys + @(
    'MinimumPasswordAge','MaximumPasswordAge','MinimumPasswordLength','PasswordComplexity','PasswordHistorySize',
    'ClearTextPassword','AllowAdministratorLockout','RequireLogonToChangePassword','ForceLogoffWhenHourExpire',
    'LSAAnonymousNameLookup','EnableAdminAccount','EnableGuestAccount'
)
$script:subcategoryPattern = '\A\{0CCE92([1-3][0-9A-F]|4[0-9AB])-69AE-11D9-BED3-505054503030\}\z'
# These handlers already come with the policy type.
$script:builtInExtensions = @('{35378EAC-683F-11D2-A89A-00C04FBBCFA2}','{827D319E-6EAC-11D2-A4EA-00C04F79F83A}',
    '{F3CCC681-B74C-4060-9F26-CD84525DCA2A}')

$script:identifier = '\A[A-Za-z0-9._-]+\z'
$script:infKey = '\A[a-z0-9_][a-z0-9_. ()-]*(\\[a-z0-9_][a-z0-9_. ()-]*)*\z'

function Test-Integer {
    param($Value)
    $Value -is [int] -or $Value -is [long]
}

function Assert-PolicyValue {
    param($Item, $Value)
    $id = $Item.id
    if ($Item.type -eq 'right' -or $Item.kind -eq 'MULTI_SZ') {
        if ($Value -isnot [array]) { throw "Expected array for $id" }
        $seen = @{}
        foreach ($element in $Value) {
            if ($element -isnot [string] -or !$element.Length -or $element -match '[\r\n\x00]') {
                throw "Invalid list element for $id"
            }
            if ($Item.type -eq 'right') {
                if ($element -cnotmatch $script:sidPattern -or $seen.ContainsKey($element)) {
                    throw "Invalid or duplicate SID for $id"
                }
                $seen[$element] = $true
            }
        }
    } elseif ($Item.kind -in 'SZ','EXPAND_SZ') {
        if ($Value -isnot [string] -or $Value -match '[\r\n\x00]') { throw "Invalid string for $id" }
    } elseif ($Item.section -eq 'System Access' -and $Item.value -is [string]) {
        if ($Value -isnot [string] -or !$Value.Length -or $Value -match '["\r\n\x00]') {
            throw "Invalid System Access string for $id"
        }
    } else {
        if (!(Test-Integer $Value) -or $Value -lt 0 -or $Value -gt [int]::MaxValue) {
            throw "Expected a nonnegative integer for $id"
        }
        if ($Item.type -eq 'audit' -and $Value -gt 3) { throw "Invalid audit value for $id" }
    }
}

function Assert-Acceptance {
    param($Item)
    $rule = $Item.accept
    $errorText = "Invalid accept for $($Item.id)"
    if ($rule -isnot [pscustomobject]) { throw $errorText }
    $fields = @($rule.PSObject.Properties.Name)
    if ('min' -in $fields -or 'max' -in $fields) {
        if (!(Test-Integer $Item.value)) { throw $errorText }
        foreach ($field in $fields) {
            if ($field -notin 'min','max' -or !(Test-Integer $rule.$field)) { throw $errorText }
        }
    } elseif ($fields.Count -ne 1) { throw $errorText }
    elseif ('oneOf' -in $fields) {
        if ($rule.oneOf -isnot [array]) { throw $errorText }
        foreach ($candidate in $rule.oneOf) { Assert-PolicyValue $Item $candidate }
    } elseif ('include' -in $fields) {
        if ($Item.type -notin 'audit','right' -or $rule.include -isnot [bool] -or !$rule.include) {
            throw $errorText
        }
    } elseif ('not' -in $fields) {
        if ($Item.value -isnot [string] -or $rule.not -isnot [array]) { throw $errorText }
        foreach ($excluded in $rule.not) {
            if ($excluded -isnot [string]) { throw $errorText }
        }
    } else { throw $errorText }
    # Checking the target also rules out reversed bounds.
    if (!(Test-Acceptance $Item $Item.value)) { throw "Target does not satisfy accept for $($Item.id)" }
}

function Test-RegistryKey {
    param($Key)
    if ($Key -isnot [string] -or $Key -match '\A;|[\x00-\x1f]') { return $false }
    # LGPO text treats a leading semicolon as a comment and trims whitespace.
    foreach ($part in $Key.Split('\')) {
        if (!$part.Length -or $part -ne $part.Trim() -or $part -in '.','..') { return $false }
    }
    $true
}

function Assert-PolicyItem {
    param($Item)
    $id = $Item.id
    $fields = @($Item.PSObject.Properties.Name)
    $allowed = @('id','description','type','ref','profiles','scope','value','accept')
    if ('ref' -in $fields -and ($Item.ref -isnot [string] -or
        $Item.ref -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9 ._-]*\z')) { throw "Invalid ref for $id" }
    if ('profiles' -in $fields) {
        if ($Item.profiles -isnot [array] -or !$Item.profiles.Count) { throw "Invalid profiles for $id" }
        $seen = @{}
        foreach ($label in $Item.profiles) {
            if ($label -isnot [string] -or $label -cnotmatch $script:identifier -or $seen.ContainsKey($label)) {
                throw "Invalid or duplicate profile for $id"
            }
            $seen[$label] = $true
        }
    }
    if ($Item.type -isnot [string] -or $Item.type -notin 'registry','security','audit','right') {
        throw "Unknown policy type for $id"
    }
    if ('scope' -in $fields -and ($Item.scope -isnot [string] -or $Item.scope -notin 'computer','user' -or
        ($Item.scope -eq 'user' -and $Item.type -ne 'registry'))) { throw "Invalid scope for $id" }
    if ($Item.type -eq 'audit') {
        $allowed += 'guid'
        if ($Item.guid -isnot [string] -or $Item.guid -notmatch ("\A" + $script:guidPattern + "\z")) {
            throw "Invalid audit GUID for $id"
        }
    } else {
        $allowed += 'name'
        if ($Item.name -isnot [string] -or !$Item.name.Length -or $Item.name -match '[\r\n\x00]|\A\*\*') {
            throw "Invalid name for $id"
        }
        if ($Item.type -eq 'right' -and $Item.name -notin $script:knownRights) { throw "Unknown right for $id" }
        if ($Item.type -eq 'security') {
            $allowed += 'section'
            if ($Item.section -isnot [string] -or $Item.section -notin 'System Access','Registry Values') {
                throw "Invalid section for $id"
            }
            if ($Item.name -notmatch '\A[a-z0-9_][a-z0-9_. -]*\z' -or $Item.name -ne $Item.name.Trim()) {
                throw "Invalid security name for $id"
            }
        }
    }
    if ($Item.type -eq 'registry' -or ($Item.type -eq 'security' -and $Item.section -eq 'Registry Values')) {
        $allowed += 'key','kind'
        if (!(Test-RegistryKey $Item.key)) { throw "Invalid registry key for $id" }
        if ($Item.type -eq 'registry') {
            $allowed += 'absent','clientExtension'
            if ('absent' -in $fields -and $Item.absent -isnot [bool]) { throw "Invalid absent for $id" }
            if ('clientExtension' -in $fields -and ($Item.clientExtension -isnot [string] -or
                $Item.clientExtension -notmatch ("\A" + $script:guidPattern + "\z") -or
                $Item.clientExtension -in $script:builtInExtensions)) { throw "Invalid clientExtension for $id" }
        } elseif ($Item.key -notmatch $script:infKey) {
            throw "Invalid INF registry key for $id"
        } elseif ('templateKind' -in $fields) {
            $allowed += 'templateKind'
            if ($Item.kind -ne 'SZ' -or $Item.templateKind -isnot [string] -or $Item.templateKind -ne 'MULTI_SZ') {
                throw "Invalid templateKind for $id"
            }
        }
        if ($Item.absent) {
            if ('kind' -in $fields -or 'value' -in $fields -or 'accept' -in $fields) {
                throw "Unexpected kind, value or accept for absent $id"
            }
        } elseif ($Item.kind -isnot [string] -or !$script:registryKinds.ContainsKey($Item.kind)) {
            throw "Invalid registry kind for $id"
        }
    }
    foreach ($field in $fields) {
        if ($field -notin $allowed) { throw "Unexpected property '$field' for $id" }
    }
    if (!$Item.absent) { Assert-PolicyValue $Item $Item.value }
    if ('accept' -in $fields) { Assert-Acceptance $Item }
}

function Assert-PolicyIntent {
    param($Item)
    # These are well formed, but would pass or change something other than what the author meant.
    # Restore skips them so that a newer check never blocks an older backup.
    $id = $Item.id
    if ($Item.key -match '(\A|\\|:)HKEY_[^\\:]*|\AHK(LM|CU|U|CR|CC)(:|\\|\z)|\AMACHINE:?(\\|\z)') {
        throw "Invalid registry key for $id. Omit the hive name."
    }
    if ($Item.type -ne 'audit' -and $Item.name -match '\A(;|\s|\(default\)\z)|\s\z') { throw "Invalid name for $id" }
    if ($Item.section -eq 'Registry Values' -and $Item.kind -eq 'MULTI_SZ' -and @($Item.value -match ',').Count) {
        throw "Invalid list element for $id. A security template splits it at the comma."
    }
    if ($Item.section -eq 'System Access') {
        $known = if ($Item.value -is [string]) { $script:accountTexts } else { $script:accountNumbers }
        if ($Item.name -notin $known) { throw "Unknown System Access name or wrong value type for $id" }
    }
    if ($Item.type -eq 'audit' -and $Item.guid -notmatch $script:subcategoryPattern) {
        throw "Unknown audit subcategory for $id"
    }
    $rule = $Item.accept
    if ($null -eq $rule) { return }
    $fields = @($rule.PSObject.Properties.Name)
    # Zero and -1 often mean "off" or "never", so make the author decide about them.
    if (('min' -in $fields -and $rule.min -lt 0) -or
        ($Item.section -eq 'System Access' -and 'max' -in $fields -and 'min' -notin $fields)) {
        throw "Invalid accept for $id. Set min to zero or more."
    }
    $empty = ($Item.type -eq 'audit' -and $Item.value -eq 0) -or ($Item.type -eq 'right' -and !$Item.value.Count)
    if (($rule.include -and $empty) -or ('not' -in $fields -and !$rule.not.Count)) {
        throw "Invalid accept for $id. Every value would pass."
    }
}

function ConvertFrom-JsonList {
    param([string]$Json, [string]$Path)
    try { ConvertFrom-Json -InputObject ('{"items":' + $Json + '}') -ErrorAction Stop }
    catch {
        # Windows PowerShell puts the text of the file in this message, which can hold values and reasons.
        $place = [regex]::Match($_.Exception.Message,'\(\d+\)|line \d+, position \d+').Value
        throw "Invalid JSON in $Path $place".TrimEnd()
    }
}

function Read-ProfileDefinition {
    param([string]$Path, [string[]]$RequestedProfile, [switch]$Saved)
    $json = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop
    if ($json -notmatch '^\s*\[') { throw 'Expected a JSON array of policies.' }
    $container = ConvertFrom-JsonList $json $Path
    $items = $container.items
    if (!$items.Count) { throw 'Empty policy definition.' }
    $ids = @{}
    $profiles = @{}
    foreach ($item in $items) {
        $id = $item.id
        if ($item -isnot [pscustomobject] -or $id -isnot [string] -or $id -cnotmatch $script:identifier -or
            $item.description -isnot [string] -or !$item.description.Trim()) {
            throw 'Invalid policy id or description.'
        }
        if ($ids.ContainsKey($id)) { throw "Duplicate policy id: $id" }
        $ids[$id] = $true
        Assert-PolicyItem $item
        if (!$Saved) { Assert-PolicyIntent $item }
        foreach ($label in $item.profiles) { $profiles[$label] = $true }
    }
    $labels = @()
    foreach ($entry in $RequestedProfile) {
        $label = $entry.Trim()
        if (!$profiles.ContainsKey($label)) { throw "Unknown profile: $label" }
        $labels += $label
    }
    foreach ($item in $items) {
        if (!$labels.Count -or ($item.profiles | Where-Object { $_ -in $labels })) { $item }
    }
}

function Assert-UniqueTarget {
    param($Items, $RequestedProfile)
    $targets = @{}
    foreach ($item in $items) {
        # A value name may itself contain a path separator.
        if ($item.key) {
            $scope = 'computer'
            if ($item.scope) { $scope = $item.scope }
            $target = ($scope,$item.key,$item.name) -join "`0"
        } elseif ($item.guid) { $target = $item.guid }
        else { $target = "$($item.type)/$($item.name)" }
        if ($targets.ContainsKey($target)) {
            $message = "Duplicate target: $($targets[$target]) and $($item.id)."
            if (!$RequestedProfile.Count) { $message += ' Specify -Profile to select a subset.' }
            throw $message
        }
        $targets[$target] = $item.id
    }
}

function Read-Definition {
    param([string]$Path, [string[]]$Profile, [switch]$Saved)
    $items = @(Read-ProfileDefinition $Path $Profile -Saved:$Saved)
    Assert-UniqueTarget $items $Profile
    $items
}
