function Get-TemplateFile {
    param($Path)
    if (!(Test-Path -LiteralPath $Path -PathType Container)) { throw "Template folder not found: $Path" }
    $files = @(Get-ChildItem -LiteralPath $Path -File -Force -ErrorAction Stop |
        Where-Object Extension -eq '.admx' | Sort-Object Name)
    if (!$files.Count) { throw "No ADMX files in $Path." }
    $files
}

function Read-TemplateXml {
    param($Path)
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    try {
        # Decode by BOM first because some UTF-16 templates declare "unicode".
        $stream = [IO.StreamReader]::new($Path, [Text.UTF8Encoding]::new($false,$true), $true)
        try {
            $reader = [Xml.XmlReader]::Create($stream,$settings)
            try {
                $document = [Xml.XmlDocument]::new()
                $document.XmlResolver = $null
                $document.Load($reader)
                $document
            } finally { $reader.Dispose() }
        } finally { $stream.Dispose() }
    } catch { Write-Warning "Cannot read '$Path': $_" }
}

function Get-TemplateTarget {
    param($Document, $Keys)
    $fields = 'decimal','longDecimal','boolean','text','multiText','enum'
    $lists = 'enabledList','disabledList','trueList','falseList','valueList'
    foreach ($policy in $Document.SelectNodes('//*[local-name()="policy"]')) {
        $class = $policy.GetAttribute('class')
        if ($class -notin 'Machine','User','Both') { continue }
        $base = $policy.GetAttribute('key')
        foreach ($node in $policy.SelectNodes('descendant-or-self::*[@valueName or local-name()="list"]')) {
            $key = $node.GetAttribute('key')
            $kind = $node.LocalName
            if ($kind -eq 'policy') { $rank = 1 }
            elseif ($node.ParentNode.LocalName -eq 'elements' -and $kind -in $fields) { $rank = 2 }
            elseif ($kind -eq 'item' -and $node.ParentNode.LocalName -in $lists) {
                $rank = 3
                if (!$key) {
                    $ancestor = $node.SelectSingleNode('ancestor::*[@defaultKey][1]')
                    if ($ancestor) { $key = $ancestor.GetAttribute('defaultKey') }
                }
            } elseif ($kind -eq 'list') { $rank = 4 }
            else { continue }
            if (!$key) { $key = $base }
            # Some Microsoft templates end the key with a backslash, which a definition cannot have.
            $key = $key.TrimEnd('\')
            if (!$Keys.ContainsKey($key)) { continue }
            [pscustomobject]@{
                Key=$key; ValueName=$node.GetAttribute('valueName'); Prefix=$node.GetAttribute('valuePrefix')
                Class=$class; Rank=$rank; DisplayName=$policy.GetAttribute('displayName')
            }
        }
    }
}

function Find-TemplateMatch {
    param($Items, $Files)
    $keys = @{}
    foreach ($item in $Items) {
        if ($item.type -ne 'registry') { continue }
        if (!$keys.ContainsKey($item.key)) { $keys[$item.key] = [Collections.Generic.List[object]]::new() }
        $keys[$item.key].Add($item)
    }
    $best = @{}
    if (!$keys.Count) { return $best }
    foreach ($file in $Files) {
        $document = Read-TemplateXml $file.FullName
        if (!$document) { continue }
        foreach ($target in Get-TemplateTarget $document $keys) {
            foreach ($item in $keys[$target.Key]) {
                $current = $best[$item.id]
                # The first match of equal rank already wins by file and document order.
                if ($current -and $current.Rank -le $target.Rank) { continue }
                $class = if ($item.scope -eq 'user') { 'User' } else { 'Machine' }
                if ($target.Class -notin $class,'Both') { continue }
                if ($target.Rank -eq 4) {
                    if (!$item.name.StartsWith($target.Prefix,[StringComparison]::OrdinalIgnoreCase)) { continue }
                } elseif (!$item.name.Equals($target.ValueName,[StringComparison]::OrdinalIgnoreCase)) { continue }
                $best[$item.id] = @{File=$file; Rank=$target.Rank; DisplayName=$target.DisplayName}
            }
        }
    }
    $best
}

function Read-TemplateString {
    param($Path)
    $strings = @{}
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $document = Read-TemplateXml $Path
        if ($document) {
            foreach ($node in $document.SelectNodes('//*[local-name()="string"][@id]')) {
                $strings[$node.GetAttribute('id')] = ($node.InnerText -replace '\s+',' ').Trim()
            }
        }
    }
    $strings
}

function Get-TemplateMap {
    [CmdletBinding()]
    param($Items, $Files, $Culture=$PSUICulture)
    $best = Find-TemplateMatch $Items $Files
    $cache = @{}
    $map = @{}
    foreach ($id in $best.Keys) {
        $match = $best[$id]
        $file = $match.File
        $name = $null
        if ($match.DisplayName -match '^\$\(string\.(.+)\)$') {
            $resource = $Matches[1]
            foreach ($language in $Culture,'en-US') {
                if (!$language) { continue }
                $path = Join-Path $file.DirectoryName "$language/$($file.BaseName).adml"
                if (!$cache.ContainsKey($path)) { $cache[$path] = Read-TemplateString $path }
                $name = $cache[$path][$resource]
                if ($name) { break }
            }
        }
        $map[$id] = @{File=$file.Name; Name=$name}
    }
    $map
}
