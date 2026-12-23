$script:guidPattern = '\{[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}'
$script:lockoutKeys = @('LockoutBadCount','ResetLockoutCount','LockoutDuration')

function Read-Definition {
    param([string]$Path)
    $json = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop
    if ($json -notmatch '^\s*\[') { throw 'Expected a JSON array of policies.' }
    $container = ConvertFrom-Json -InputObject ('{"items":' + $json + '}') -ErrorAction Stop
    $items = $container.items
    if (!$items.Count) { throw 'Empty policy definition.' }
    $ids = @{}
    $targets = @{}
    foreach ($item in $items) {
        $id = $item.id
        if ($id -isnot [string] -or $id -notmatch '\A[a-z0-9_.-]+\z' -or
            $item.description -isnot [string] -or !$item.description.Trim()) {
            throw 'Invalid policy id or description.'
        }
        if ($ids.ContainsKey($id)) { throw "Duplicate policy id: $id" }
        $ids[$id] = $true
        if (($item.value -isnot [int] -and $item.value -isnot [long]) -or
            $item.value -lt 0 -or $item.value -gt [int]::MaxValue) {
            throw "Expected a nonnegative integer for $id"
        }
        if ($item.type -isnot [string] -or $item.type -notin 'registry','security','audit') {
            throw "Unknown policy type for $id"
        }
        if ($item.type -eq 'audit') {
            if ($item.guid -isnot [string] -or $item.guid -notmatch ("\A" + $script:guidPattern + "\z")) {
                throw "Invalid audit GUID for $id"
            }
            if ($item.value -gt 3) { throw "Invalid audit value for $id" }
            $target = $item.guid
        } else {
            if ($item.name -isnot [string] -or $item.name -notmatch '\A[a-z0-9_][a-z0-9_. -]*\z' -or
                $item.name -ne $item.name.Trim()) { throw "Invalid name for $id" }
            if ($item.type -eq 'security' -and ($item.section -isnot [string] -or
                $item.section -notin 'System Access','Registry Values')) { throw "Invalid section for $id" }
            if ($item.type -eq 'security' -and $item.section -eq 'System Access') {
                $target = $item.name
            } else {
                if ($item.kind -isnot [string] -or $item.kind -ne 'DWORD' -or
                    $item.key -isnot [string] -or $item.key -notmatch '\A[a-z0-9_][a-z0-9_. ()-]*(\\[a-z0-9_][a-z0-9_. ()-]*)*\z' -or
                    $item.key -match ' (\\|$)') { throw "Invalid DWORD registry target for $id" }
                $target = "$($item.key)\$($item.name)"
            }
        }
        if ($targets.ContainsKey($target)) { throw "Duplicate target: $target" }
        $targets[$target] = $true
    }
    $items
}
