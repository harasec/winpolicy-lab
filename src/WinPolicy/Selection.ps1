function Resolve-PolicySelector {
    param($Items, [string]$Selector)
    $found = $false
    foreach ($item in $Items) {
        if ($item.id.Equals($Selector,[StringComparison]::OrdinalIgnoreCase) -or
            ($item.ref -and ($item.ref.Equals($Selector,[StringComparison]::OrdinalIgnoreCase) -or
                $item.ref.StartsWith("$Selector.",[StringComparison]::OrdinalIgnoreCase)))) {
            $found = $true
            $item.id
        }
    }
    if (!$found) { throw "No policy matches '$Selector' in the selected profiles." }
}

function Get-SelectorMap {
    param($Items, $Options, $Name)
    $map = @{}
    if (!$Options.ContainsKey($Name)) { return $map }
    $selectors = $Options[$Name]
    if (!$selectors.Count) { throw "Empty -$Name. Quote numeric identifiers." }
    foreach ($entry in $selectors) {
        if ($entry -isnot [string]) { throw "Use strings for -$Name. Quote numeric identifiers." }
        $selector = $entry.Trim()
        if (!$selector.Length) { throw 'Empty policy selector.' }
        foreach ($id in Resolve-PolicySelector $Items $selector) { $map[$id] = $true }
    }
    $map
}

function Read-ExceptionMap {
    param($Items, $Path)
    $result = @{}
    if (!$Path) { return $result }
    $json = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop
    if ($json -notmatch '^\s*\[') { throw 'Expected a JSON array of exceptions.' }
    $container = ConvertFrom-Json -InputObject ('{"items":' + $json + '}') -ErrorAction Stop
    $seen = @{}
    foreach ($entry in $container.items) {
        if ($entry -isnot [pscustomobject] -or @($entry.PSObject.Properties.Name).Count -ne 2 -or
            $entry.id -isnot [string] -or !$entry.id.Trim() -or
            $entry.reason -isnot [string] -or !$entry.reason.Trim()) {
            throw "Expected only nonempty id and reason strings in $Path."
        }
        $selector = $entry.id.Trim()
        if ($seen.ContainsKey($selector)) { throw "Duplicate exception: $selector" }
        $seen[$selector] = $true
        foreach ($id in Resolve-PolicySelector $Items $selector) {
            # Different selectors can cover the same item. Keep both explanations.
            if ($result.ContainsKey($id)) { $result[$id] += "`n" + $entry.reason }
            else { $result[$id] = $entry.reason }
        }
    }
    $result
}

function Get-SelectedPolicy {
    param($Path, $Options, [switch]$ReportExceptions, [switch]$KeepUser)
    foreach ($label in $Options.Profile) {
        if ($label -isnot [string]) { throw 'Use strings for -Profile. Quote numeric names.' }
    }
    $items = @(Read-ProfileDefinition $Path $Options.Profile)
    # Validate exclusions against the full profile even if Include narrows this run.
    $included = Get-SelectorMap $items $Options 'Include'
    $excluded = Get-SelectorMap $items $Options 'Exclude'
    $reasons = Read-ExceptionMap $items $Options.ExceptionPath
    $visible = @($items | Where-Object {
        (!$included.Count -or $included.ContainsKey($_.id)) -and !$excluded.ContainsKey($_.id)
    })
    $active = @($visible | Where-Object { !$reasons.ContainsKey($_.id) })
    Assert-UniqueTarget $active $Options.Profile
    if (!$KeepUser) {
        $users = @($active | Where-Object scope -eq user)
        if ($users.Count) {
            Write-Warning "Skipping user policies, which only Test -Effective and Export support: $($users.id -join ', ')"
            $active = @($active | Where-Object { $_.scope -ne 'user' })
            $visible = @($visible | Where-Object { $_.id -notin $users.id })
        }
    }
    if (!$active.Count -and !($ReportExceptions -and $visible.Count)) { throw 'No applicable policies.' }
    @{Items=$active; Visible=$visible; Reasons=$reasons}
}
