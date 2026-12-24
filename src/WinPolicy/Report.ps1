function Get-ReportTemplate {
    param($Items, $TemplatePath, $CandidatePath)
    $map = @{}
    $seen = @{}
    $installed = $true
    $folders = @($TemplatePath)
    if ($CandidatePath) { $folders += $CandidatePath }
    foreach ($folder in $folders) {
        $files = @(Get-TemplateFile $folder)
        $path = $files[0].DirectoryName
        if ($seen.ContainsKey($path)) { continue }
        $seen[$path] = $true
        $remaining = @($Items | Where-Object { $_.type -eq 'registry' -and !$map.ContainsKey($_.id) })
        $found = Get-TemplateMap $remaining $files
        foreach ($item in $remaining) {
            $match = $found[$item.id]
            if ($match) {
                $display = if ($installed) { 'Template' } else { 'Missing' }
                $map[$item.id] = @{Display=$display; File=$match.File; Name=$match.Name}
            } elseif ($installed -and $item.key -match '^Software\\Policies\\Microsoft\\WindowsFirewall(\\|$)') {
                $map[$item.id] = @{Display='Firewall'}
            }
        }
        $installed = $false
    }
    $map
}

function Format-ReportValue {
    param($Value)
    if ($Value -isnot [array]) { return [string]$Value }
    if (!$Value.Count) { return '[]' }
    $parts = foreach ($entry in $Value) { Format-ReportValue $entry }
    $parts -join '; '
}

function Format-ReportAccept {
    param($Rule)
    if (!$Rule) { return '' }
    if ($Rule.include) { return 'include' }
    if ($null -ne $Rule.oneOf) {
        $choices = foreach ($value in $Rule.oneOf) { Format-ReportValue $value }
        return $choices -join ' | '
    }
    if ($null -ne $Rule.not) {
        $quoted = foreach ($value in $Rule.not) { '"' + $value.Replace('"','""') + '"' }
        return 'not ' + ($quoted -join ', ')
    }
    $bounds = foreach ($key in 'min','max') {
        if ($null -ne $Rule.$key) { "$key $($Rule.$key)" }
    }
    $bounds -join ', '
}

function Format-ReportTarget {
    param($Item)
    if ($Item.type -eq 'audit') { return $Item.guid }
    if (!$Item.key) { return $Item.name }
    $hive = if ($Item.scope -eq 'user') { 'HKCU' } else { 'HKLM' }
    "$hive\$($Item.key) : $($Item.name)"
}

function Get-AccountName {
    param([string]$Sid)
    [Security.Principal.SecurityIdentifier]::new($Sid).Translate([Security.Principal.NTAccount]).Value
}

function Format-ReportRight {
    param($Value, $Cache)
    if ($Value -is [array]) {
        # PowerShell would otherwise flatten oneOf choices and drop empty assignments.
        return ,@(foreach ($entry in $Value) { Format-ReportRight $entry $Cache })
    }
    if ($null -eq $Value -or $Value -notmatch $script:sidPattern) { return $Value }
    if (!$Cache.ContainsKey($Value)) {
        # An unreachable domain can make even a failed lookup expensive.
        try { $Cache[$Value] = "$(Get-AccountName $Value) ($Value)" }
        catch { $Cache[$Value] = $Value }
    }
    $Cache[$Value]
}

function Get-ReportRow {
    param($Items, $Results, $Templates, [switch]$Effective)
    $byId = @{}
    $accounts = @{}
    foreach ($result in $Results) { $byId[$result.Id] = $result }
    foreach ($item in $Items) {
        $result = $byId[$item.id]
        $scope = if ($item.scope) { $item.scope } else { 'computer' }
        if (!$result) {
            if ($Effective -or $scope -ne 'user') { throw "Missing test result for $($item.id)." }
            $result = @{Status='NotEvaluated'; Reason='Use -Effective to evaluate user policies.'}
        }
        $template = $Templates[$item.id]
        $display = if ($item.type -ne 'registry') { 'Security' }
        elseif ($template) { $template.Display }
        else { 'Missing' }
        $name = if ($template.Name) { $template.Name } else { $item.description }
        $desired = $item.value
        $actual = $result.Actual
        $accept = $item.accept
        if ($item.type -eq 'right') {
            $desired = Format-ReportRight $desired $accounts
            $actual = Format-ReportRight $actual $accounts
            if ($null -ne $accept.oneOf) {
                $accept = @{oneOf=(Format-ReportRight $accept.oneOf $accounts)}
            }
        }
        [pscustomobject]@{
            Ref=$item.ref; Id=$item.id; Name=$name; Description=$item.description; Target=(Format-ReportTarget $item)
            Type=$item.type; Scope=$scope
            Desired=$desired; Accept=$accept; Actual=$actual
            PolicyValue=$result.PolicyValue; Status=$result.Status; Display=$display
            TemplateFile=$template.File; Reason=$result.Reason
        }
    }
}

function Get-ReportSummary {
    param($Path, $Rows)
    $missing = @($Rows | Where-Object Display -eq Missing)
    [pscustomobject]@{
        Path=$Path
        Total=$Rows.Count
        Compliant=@($Rows | Where-Object Status -eq Compliant).Count
        NonCompliant=@($Rows | Where-Object Status -eq NonCompliant).Count
        Exception=@($Rows | Where-Object Status -eq Exception).Count
        NotEvaluated=@($Rows | Where-Object Status -eq NotEvaluated).Count
        Missing=$missing.Count
        RequiredTemplates=@($missing | Where-Object TemplateFile | ForEach-Object { $_.TemplateFile } | Sort-Object -Unique)
        Unresolved=@($missing | Where-Object { !$_.TemplateFile } | ForEach-Object { $_.Id })
    }
}

function Format-CsvCell {
    param($Value)
    $text = Format-ReportValue $Value
    if ($text -match '\A[=+@\t\r\n\uFF1D\uFF0B\uFF0D\uFF20-]' -and $text -notmatch '\A[+-]?[0-9]+\z') { return "'" + $text }
    $text
}

function ConvertTo-ReportCsv {
    param($Rows)
    $records = foreach ($row in $Rows) {
        $fields = [ordered]@{}
        foreach ($property in $row.PSObject.Properties) {
            $value = $property.Value
            if ($property.Name -eq 'Accept') { $value = Format-ReportAccept $value }
            $fields[$property.Name] = Format-CsvCell $value
        }
        [pscustomobject]$fields
    }
    (($records | ConvertTo-Csv -NoTypeInformation) -join "`r`n") + "`r`n"
}

function Format-HtmlValue {
    param($Value, $Type, [switch]$Choice)
    if ($Value -is [array] -and $Value.Count) {
        $separator = if ($Choice) { '、' } else { '<br>' }
        $parts = foreach ($entry in $Value) { Format-HtmlValue $entry $Type -Choice:$Choice }
        return $parts -join $separator
    }
    $text = if ($null -eq $Value) { '値なし' }
    elseif ($Value -is [array]) {
        if ($Type -eq 'right') { '割り当てなし' } else { '空の一覧' }
    }
    elseif ($Value -is [string] -and !$Value.Length) { '（空の文字列）' }
    elseif ($Type -eq 'audit' -and $Value -in 0,1,2,3) { @('監査なし','成功','失敗','成功と失敗')[[int]$Value] }
    else { [string]$Value }
    [Net.WebUtility]::HtmlEncode($text)
}

function Format-HtmlChoice {
    param($Value, $Desired, $Type)
    # Lists can be long and nearly equal, so show only what a choice adds to the desired value.
    if ($Value -is [array] -and $Desired.Count) {
        # -in follows the culture and can call two values equal that the verdict tells apart.
        $known = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in $Desired) { $null = $known.Add($entry) }
        $extra = @($Value | Where-Object { !$known.Contains($_) })
        $known.ExceptWith([string[]]$Value)
        if (!$known.Count) {
            if (!$extra.Count) { return 'あるべき値' }
            return 'あるべき値 + ' + (Format-HtmlValue $extra $Type -Choice)
        }
    }
    Format-HtmlValue $Value $Type -Choice
}

function Format-HtmlAccept {
    param($Rule, $Type, $Desired)
    if (!$Rule) { return '' }
    if ($Type -eq 'audit' -and ($null -ne $Rule.min -or $null -ne $Rule.max)) {
        # The numbers are flags, so a range says nothing to a reader.
        $names = foreach ($value in 0..3) {
            if (($null -eq $Rule.min -or $value -ge $Rule.min) -and ($null -eq $Rule.max -or $value -le $Rule.max)) {
                Format-HtmlValue $value $Type
            }
        }
        return $names -join ' または '
    }
    if ($null -ne $Rule.oneOf) {
        $separator = if ($Desired -is [array]) { '<br>または ' } else { ' または ' }
        $choices = foreach ($value in $Rule.oneOf) { Format-HtmlChoice $value $Desired $Type }
        return $choices -join $separator
    }
    $text = if ($Rule.include) { 'ほかが加わっても合格' }
    elseif ($null -ne $Rule.not) {
        $names = @($Rule.not | Where-Object { $_.Length } | ForEach-Object { "「$_」" }) -join ''
        if (!$names) { '空でない値' }
        elseif ('' -in $Rule.not) { "${names}と空以外" }
        else { "${names}以外" }
    }
    elseif ($null -ne $Rule.min -and $null -ne $Rule.max) { "$($Rule.min)〜$($Rule.max)" }
    elseif ($null -ne $Rule.min) { "$($Rule.min) 以上" }
    elseif ($null -ne $Rule.max) { "$($Rule.max) 以下" }
    [Net.WebUtility]::HtmlEncode($text)
}

function ConvertTo-ReportHtmlRow {
    param($Row, [switch]$Effective)
    $statuses = @{Compliant='合格'; NonCompliant='不合格'; Exception='例外'; NotEvaluated='未判定'}
    $displays = @{
        Template='管理用テンプレート'; Firewall='専用の画面（ファイアウォール）'
        Security='セキュリティの設定'; Missing='出ない'
    }
    $number = if ($Row.Ref) { $Row.Ref } else { $Row.Id }
    $number = [Net.WebUtility]::HtmlEncode($number)
    $name = [Net.WebUtility]::HtmlEncode($Row.Name)
    if (!$Row.Name.Equals($Row.Description,[StringComparison]::Ordinal)) {
        $name += '<small>' + [Net.WebUtility]::HtmlEncode($Row.Description) + '</small>'
    }
    $name += '<small class="target">' + [Net.WebUtility]::HtmlEncode($Row.Target) + '</small>'
    $desired = Format-HtmlValue $Row.Desired $Row.Type
    # Leave a cell empty when nothing was read, so that it does not look like a missing value.
    $actual = $policy = ''
    if ($Row.Status -in 'Compliant','NonCompliant') {
        $actual = Format-HtmlValue $Row.Actual $Row.Type
        if ($Row.Type -eq 'registry' -and !$Effective) { $policy = Format-HtmlValue $Row.PolicyValue }
    }
    $accept = Format-HtmlAccept $Row.Accept $Row.Type $Row.Desired
    $class = [Net.WebUtility]::HtmlEncode("$($Row.Status) $($Row.Display)")
    $file = [Net.WebUtility]::HtmlEncode($Row.TemplateFile)
    $reason = [Net.WebUtility]::HtmlEncode($Row.Reason)
    @"
<tr class="$class">
<td>$number</td><th scope="row">$name</th><td>$desired</td><td>$accept</td><td>$actual</td><td>$policy</td>
<td class="status">$($statuses[$Row.Status])</td><td>$($displays[$Row.Display])</td><td>$file</td><td>$reason</td>
</tr>
"@
}

function Get-ReportStyle {
    param($Headings)
    $labels = for ($i=0; $i -lt $Headings.Count; $i++) {
        '  tbody tr > :nth-child({0})::before {{ content: "{1}" }}' -f ($i+1),$Headings[$i]
    }
    @"
body { margin: 2rem auto; padding: 0 2%; max-width: 100rem; color: #183044; font: 1rem/1.6 sans-serif; overflow-wrap: anywhere }
h1 { margin: 0; font-size: 1.6rem }
h2 { margin-top: 1.5rem; font-size: 1.1rem }
p, ul { margin: .4rem 0 }
label { display: inline-block; margin: 1rem 1rem 1rem 0; cursor: pointer }
section { overflow-x: auto }
table { width: 100%; min-width: 84rem; border-collapse: collapse; table-layout: fixed; font-size: .9rem }
th, td { text-align: left; vertical-align: top; padding: .5rem; border-bottom: 1px solid #b6c7d1; white-space: pre-wrap }
thead { background: #203e54; color: white }
thead th { box-sizing: border-box }
thead th:nth-child(1) { width: 6% }
thead th:nth-child(2) { width: 15.5% }
thead th:nth-child(3), thead th:nth-child(4), thead th:nth-child(5) { width: 15% }
thead th:nth-child(6), thead th:nth-child(7), thead th:nth-child(10) { width: 5% }
thead th:nth-child(8) { width: 8% }
small { display: block; font-weight: normal; color: #43596a }
.target { font-family: Consolas, monospace }
tbody tr:nth-child(even) { background: #f1f6f8 }
.status { font-weight: bold }
.NonCompliant .status, .NotEvaluated .status { color: #a52813 }
#attention:checked ~ section tbody tr:not(.NonCompliant):not(.NotEvaluated),
#missing:checked ~ section tbody tr:not(.Missing) { display: none }
@media screen and (max-width: 68rem) {
  table, tbody, tr { display: block; min-width: 0 }
  thead { position: absolute; clip-path: inset(50%); width: 1px; overflow: hidden }
  tbody tr { border: 1px solid #b6c7d1; margin: .75rem 0 }
  tbody tr > * { display: table; table-layout: fixed; box-sizing: border-box; width: 100% }
  tbody tr > :empty { display: none }
  tbody tr > ::before {
    display: table-cell; vertical-align: top; width: 35%; padding-right: .5rem; color: #43596a; font-weight: normal
  }
$($labels -join "`n")
}
@media print {
  @page { size: landscape; margin: 10mm }
  body { margin: 0; padding: 0; font-size: 10pt }
  input, label { display: none }
  section { overflow: visible }
  table { min-width: 0; font-size: 8pt }
  th, td { padding: 3pt; color: black; border: 1px solid #999 }
  tr { break-inside: avoid }
}
"@
}

function ConvertTo-ReportHtml {
    param($Rows, $Summary, [switch]$Effective)
    $headings = '番号','設定名','あるべき値','許容','今の値','ポリシーの値','合否','画面での表示','テンプレート','理由'
    $computer = [Net.WebUtility]::HtmlEncode([Environment]::MachineName)
    # The Japanese calendar would turn 2026 into 08.
    $time = [Net.WebUtility]::HtmlEncode([DateTimeOffset]::Now.ToString('yyyy-MM-dd HH:mm:ss zzz',[Globalization.CultureInfo]::InvariantCulture))
    $files = foreach ($file in $Summary.RequiredTemplates) {
        $count = @($Rows | Where-Object { $_.Display -eq 'Missing' -and $_.TemplateFile -eq $file }).Count
        "<li>$([Net.WebUtility]::HtmlEncode($file))　$count 件</li>"
    }
    $required = if ($files) { "<ul>$($files -join "`n")</ul>`n<p>候補が見つからない項目 $($Summary.Unresolved.Count) 件</p>" }
    elseif ($Summary.Missing) { '<p>見つかっていません。候補のフォルダーは -CandidatePath で指定します。</p>' }
    else { '<p>ありません。</p>' }
    $method = if ($Effective) { '実効値だけ（-Effective）' } else { '実効値とローカルポリシーの値' }
    $body = foreach ($row in $Rows) { ConvertTo-ReportHtmlRow $row -Effective:$Effective }
    @"
<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ポリシー設定の一覧</title>
<style>
$(Get-ReportStyle $headings)
</style>
</head>
<body>
<h1>ポリシー設定の一覧</h1>
<p>コンピューター名 $computer　作成日時 $time　判定に使った値 $method</p>
<p>全 $($Summary.Total) 件　合格 $($Summary.Compliant) 件　不合格 $($Summary.NonCompliant) 件　例外 $($Summary.Exception) 件　未判定 $($Summary.NotEvaluated) 件　画面に出ない項目 $($Summary.Missing) 件</p>
<h2>画面に設定名が出ない項目に必要なファイル</h2>
$required
<input type="checkbox" id="attention"> <label for="attention">不合格と未判定だけ</label>
<input type="checkbox" id="missing"> <label for="missing">画面に出ない項目だけ</label>
<section>
<table>
<thead><tr><th>$($headings -join '</th><th>')</th></tr></thead>
<tbody>
$($body -join "`n")
</tbody>
</table>
</section>
</body>
</html>
"@
}

function Write-PolicyReport {
    param($Rows, $Summary, [switch]$Effective)
    $path = $Summary.Path
    $content = if ([IO.Path]::GetExtension($path) -eq '.csv') { ConvertTo-ReportCsv $Rows }
    else { ConvertTo-ReportHtml $Rows $Summary -Effective:$Effective }
    # Move without replacement in case another writer created the report during evaluation.
    $temp = Join-Path ([IO.Path]::GetDirectoryName($path)) ([IO.Path]::GetRandomFileName())
    try {
        [IO.File]::WriteAllText($temp,$content,[Text.UTF8Encoding]::new($true))
        [IO.File]::Move($temp,$path)
    } finally { [IO.File]::Delete($temp) }
}
