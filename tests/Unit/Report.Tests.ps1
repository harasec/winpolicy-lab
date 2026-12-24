Import-Module "$PSScriptRoot/../../src/WinPolicy/WinPolicy.psd1" -Force

InModuleScope WinPolicy {
    Describe 'Policy report' {
        BeforeEach {
            $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            foreach ($folder in 'local/en-US','first','second','empty') {
                [void][IO.Directory]::CreateDirectory("$dir/$folder")
            }
            $def = "$dir/policies.json"
            $csv = Join-Path $dir 'result.CSV'
            $html = Join-Path $dir 'result.HTML'
            $params = @{
                DefinitionPath=$def; TemplatePath="$dir/local"; CandidatePath=@("$dir/first","$dir/second")
                ExceptionPath="$dir/except.json"
            }
            Set-Content "$dir/local/Core.admx" '<policy class="Both" key="K" valueName="Title" displayName="$(string.T)"/>'
            Set-Content "$dir/local/en-US/Core.adml" '<string id="T">=Title &amp; &lt;script&gt;</string>'
            Set-Content "$dir/first/Zeta.admx" '<policy class="Both" key="K"><elements><list valuePrefix="Flag"/></elements></policy>'
            Set-Content "$dir/second/Alpha.admx" @'
<policies>
  <policy class="Both" key="K" valueName="FlagA"/>
  <policy class="User" key="K" valueName="User"/>
</policies>
'@
            Set-Content $params.ExceptionPath '[{"id":"skip","reason":"@skip <script>"}]'
            $base = @{type='registry';key='K';profiles=@('Lab');kind='DWORD';value=3;description='Sample'}
            $wall = 'software\Policies\Microsoft\WindowsFirewall'
            $items = @(
                @{id='title';ref='Lab.A';type='registry';key='K';name='Title';kind='SZ';value='+<script>';description='A <script>';accept=@{not=@('A','')}}
                ($base+@{id='flag';name='FlagA';accept=@{min=1;max=5}})
                ($base+@{id='person';name='User';scope='user'})
                ($base+@{id='skip';name='FlagB';accept=@{oneOf=@(1,3)}})
                @{id='root';type='registry';key=$wall;name='R';absent=$true;description='Root'}
                @{id='child';type='registry';key="$wall\Sub";name='C';absent=$true;description='Child'}
                @{id='other';type='registry';key="$wall-extra";name='O';absent=$true;description='Other'}
                @{id='audit';type='audit';guid='{0CCE9212-69AE-11D9-BED3-505054503030}';value=3;accept=@{include=$true};description='Events'}
                @{id='right';type='right';name='SeTcbPrivilege';value=@();description='Rights'}
                @{id='account';type='security';section='System Access';name='MaximumPasswordAge';value=2;description='Age'}
            )
            ConvertTo-Json -InputObject $items -Depth 5 | Set-Content $def -Encoding UTF8
            Mock Confirm-Environment {}
            Mock Get-PolicyResult {
                foreach ($item in $Items) {
                    switch ($item.id) {
                        title { Format-PolicyResult $item '-<script>' '=1+1' $false }
                        audit { Format-PolicyResult $item 0 $null $false }
                        account { Format-PolicyResult $item -1 $null $false }
                        person { Format-PolicyResult $item @(3,4) $null $false }
                        default { Format-PolicyResult $item $item.value $item.value $true }
                    }
                }
            }
        }

        It 'exports selected rows in order with status totals and the first matching candidate folder' {
            $result = Export-PolicyReport @params -ReportPath $csv
            @($result).Count | Should -Be 1
            $result.Path | Should -BeExactly $csv
            $result.Total | Should -Be 10
            $result.Compliant | Should -Be 5
            $result.NonCompliant | Should -Be 3
            $result.Exception | Should -Be 1
            $result.NotEvaluated | Should -Be 1
            $result.Missing | Should -Be 4
            $result.RequiredTemplates -join ',' | Should -BeExactly 'Alpha.admx,Zeta.admx'
            $result.Unresolved -is [array] | Should -BeTrue
            $result.Unresolved -join ',' | Should -BeExactly 'other'
            $rows = @(Import-Csv $csv -Encoding UTF8)
            $rows[0].PSObject.Properties.Name -join ',' | Should -BeExactly (
                'Ref,Id,Name,Description,Target,Type,Scope,Desired,Accept,Actual,PolicyValue,Status,Display,TemplateFile,Reason')
            $rows.Id -join ',' | Should -BeExactly 'title,flag,person,skip,root,child,other,audit,right,account'
            $rows.Display -join ',' | Should -BeExactly (
                'Template,Missing,Missing,Missing,Firewall,Firewall,Missing,Security,Security,Security')
            $rows.TemplateFile -join ',' | Should -BeExactly 'Core.admx,Zeta.admx,Alpha.admx,Zeta.admx,,,,,,'
            $rows[0].Scope | Should -BeExactly 'computer'
            $rows[0].Target | Should -BeExactly 'HKLM\K : Title'
            $rows[2].Target | Should -BeExactly 'HKCU\K : User'
            $rows[7].Target | Should -BeExactly '{0CCE9212-69AE-11D9-BED3-505054503030}'
            $rows[9].Target | Should -BeExactly 'MaximumPasswordAge'
            $rows[1].Name | Should -Be 'Sample'
            $rows[2].Scope | Should -Be 'user'
            $rows[2].Status | Should -Be 'NotEvaluated'
            $rows[2].Reason | Should -BeExactly 'Use -Effective to evaluate user policies.'
            $rows[3].Status | Should -Be 'Exception'
            $rows[3].Actual | Should -BeNullOrEmpty
            $rows[4].Desired | Should -BeNullOrEmpty
            $rows[8].Desired | Should -BeExactly '[]'
            $rows.Accept -join '/' | Should -BeExactly 'not "A", ""/min 1, max 5//1 | 3////include//'
        }

        It 'writes a UTF-8 BOM and neutralizes formulas in every column except signed integers' {
            $null = Export-PolicyReport @params -ReportPath $csv
            [BitConverter]::ToString([IO.File]::ReadAllBytes($csv)[0..2]) | Should -Be 'EF-BB-BF'
            $rows = @(Import-Csv $csv -Encoding UTF8)
            $rows[0].Name | Should -BeExactly "'=Title & <script>"
            $rows[0].Desired | Should -BeExactly "'+<script>"
            $rows[0].Actual | Should -BeExactly "'-<script>"
            $rows[0].PolicyValue | Should -BeExactly "'=1+1"
            $rows[3].Reason | Should -BeExactly "'@skip <script>"
            $rows[9].Actual | Should -BeExactly '-1'
            foreach ($value in ([char]9 + 'X'),([char]13 + 'Y'),([char]10 + 'Z'),'-1.5','+2+3','＝1','＋1','－1','＠A') {
                Format-CsvCell $value | Should -BeExactly "'$value"
            }
            Format-CsvCell '+123' | Should -BeExactly '+123'
        }

        It 'keeps user-only selections and passes all filters and Effective to Test' {
            $report = Export-PolicyReport @params -ReportPath $csv -Include person
            $report.NotEvaluated | Should -Be 1
            $path = "$dir/selected.csv"
            $report = Export-PolicyReport @params -ReportPath $path -Profile Lab -Include person,skip,flag -Exclude flag -Effective
            $report.Total | Should -Be 2
            $report.Exception | Should -Be 1
            $rows = @(Import-Csv $path -Encoding UTF8)
            $rows.Id -join ',' | Should -Be 'person,skip'
            $rows[0].Actual | Should -Be '3; 4'
            Should -Invoke Get-PolicyResult -Times 1 -Exactly -ParameterFilter { $Effective -and $Items.Count -eq 1 }
        }

        It 'gives installed templates priority over the firewall screen even without ADML' {
            Set-Content "$dir/local/Wall.admx" ('<policy class="Machine" key="{0}" valueName="R"/>' -f $wall)
            $report = Export-PolicyReport $def $csv -TemplatePath "$dir/local" -Include root
            $report.RequiredTemplates.Count | Should -Be 0
            $row = Import-Csv $csv -Encoding UTF8
            $row.Name | Should -Be 'Root'
            $row.Display | Should -Be 'Template'
        }

        It 'escapes HTML, translates audit and status labels and provides intersecting CSS filters' {
            $result = Export-PolicyReport @params -ReportPath $html
            $result.Total | Should -Be 10
            $text = [IO.File]::ReadAllText($html)
            $text | Should -Not -Match '<script|<link|https?://'
            foreach ($part in 'lang="ja"',"default-src 'none'; style-src 'unsafe-inline'",'ポリシー設定の一覧',
                '画面に設定名が出ない項目に必要なファイル','Zeta.admx','2 件','見つからない項目 1 件',
                '不合格と未判定だけ','画面に出ない項目だけ',':checked','@media print','Lab.A',
                '=Title &amp; &lt;script&gt;','<small>A &lt;script&gt;</small>','+&lt;script&gt;',
                '-&lt;script&gt;','@skip &lt;script&gt;','値なし','成功と失敗','監査なし','専用の画面（ファイアウォール）',
                'セキュリティの設定','管理用テンプレート','合格','不合格','未判定','例外') {
                $text | Should -Match ([regex]::Escape($part))
            }
            $text | Should -Not -Match "<small>Sample</small>|'=[T]|'@skip"
            [regex]::Matches($text,'<tr class=').Count | Should -Be 10
        }

        It 'leaves cells empty when nothing was read and shows absent values otherwise' {
            Mock Get-PolicyResult { foreach ($item in $Items) { Format-PolicyResult $item $null $null $false } }
            $cells = {
                param($Path)
                $rows = @{}
                foreach ($row in [regex]::Matches([IO.File]::ReadAllText($Path),'(?s)<tr class=.*?</tr>')) {
                    $found = @([regex]::Matches($row.Value,'(?s)<t[dh][^>]*>(.*?)</t[dh]>') | ForEach-Object { $_.Groups[1].Value })
                    $rows[$found[0]] = $found[4..5] -join '/'
                }
                $rows
            }
            $null = Export-PolicyReport @params -ReportPath $html
            $text = & $cells $html
            $text['Lab.A'] | Should -BeExactly '値なし/値なし'
            $text['audit'] | Should -BeExactly '値なし/'
            $text['person'] | Should -BeExactly '/'
            $text['skip'] | Should -BeExactly '/'
            $path = "$dir/effective.html"
            $null = Export-PolicyReport @params -ReportPath $path -Effective
            (& $cells $path)['Lab.A'] | Should -BeExactly '値なし/'
            [IO.File]::ReadAllText($path) | Should -Match '実効値だけ'
        }

        It 'marks unset users and empty strings instead of leaving the cell blank' {
            Format-HtmlValue @($null) | Should -BeExactly '値なし'
            Format-HtmlValue @(1,$null) | Should -BeExactly '1; 値なし'
            Format-HtmlValue '' | Should -BeExactly '（空の文字列）'
            Format-HtmlValue @() | Should -BeExactly '[]'
            Format-HtmlValue @('<a>','b') | Should -BeExactly '&lt;a&gt;; b'
            Mock Get-PolicyResult {
                foreach ($item in $Items) { Format-PolicyResult $item (Get-UserRegistryResult $item @()).Actual $null $false }
            }
            Mock Get-UserRegistryResult { [pscustomobject]@{Actual=@($null); Valid=$false} }
            $null = Export-PolicyReport @params -ReportPath $html -Include person -Effective
            [IO.File]::ReadAllText($html) | Should -Match '<td>値なし</td>'
        }

        It 'writes the time in the Gregorian calendar' {
            $thread = [Threading.Thread]::CurrentThread
            $saved = $thread.CurrentCulture
            try {
                $culture = [Globalization.CultureInfo]::new('ja-JP')
                $culture.DateTimeFormat.Calendar = [Globalization.JapaneseCalendar]::new()
                $thread.CurrentCulture = $culture
                $null = Export-PolicyReport @params -ReportPath $html
            } finally { $thread.CurrentCulture = $saved }
            [IO.File]::ReadAllText($html) | Should -Match "作成日時 $([DateTime]::Now.ToString('yyyy',[Globalization.CultureInfo]::InvariantCulture))-"
        }

        It 'explains an empty list of required templates' {
            $null = Export-PolicyReport $def $html -TemplatePath "$dir/local" -Include flag
            [IO.File]::ReadAllText($html) | Should -Match '見つかっていません。候補のフォルダー'
            $path = "$dir/none.html"
            $null = Export-PolicyReport $def $path -TemplatePath "$dir/local" -Include title
            [IO.File]::ReadAllText($path) | Should -Match '<p>ありません。</p>'
        }

        It 'retains exception details even for user policies and resolves candidate names' {
            [void][IO.Directory]::CreateDirectory("$dir/second/en-US")
            Set-Content "$dir/second/Alpha.admx" '<policy class="User" key="K" valueName="User" displayName="$(string.U)"/>'
            Set-Content "$dir/second/en-US/Alpha.adml" '<string id="U">User preference</string>'
            Set-Content $params.ExceptionPath '[{"id":"person","reason":"temporary"}]'
            $report = Export-PolicyReport @params -ReportPath $csv -Include person
            $report.Exception | Should -Be 1
            $row = Import-Csv $csv -Encoding UTF8
            $row.Reason | Should -BeExactly 'temporary'
            $row.Display | Should -Be 'Missing'
            $row.Name | Should -BeExactly 'User preference'
            Should -Invoke Get-PolicyResult -Times 0
        }

        It 'preserves a file created between validation and writing' {
            $rows = @([pscustomobject]@{Name='sample'})
            Set-Content $csv 'concurrent'
            { Write-PolicyReport $rows @{Path=$csv} } | Should -Throw
            Get-Content $csv | Should -BeExactly 'concurrent'
        }

        It 'formats nested values and bounds without losing zeros' {
            Format-ReportValue @(@('a','b'),@()) | Should -BeExactly 'a; b; []'
            Format-ReportAccept @{min=0} | Should -BeExactly 'min 0'
            Format-ReportAccept @{max=4} | Should -BeExactly 'max 4'
            Format-ReportAccept @{oneOf=@(@('a','b'),@())} | Should -BeExactly 'a; b | []'
        }

        It 'validates paths before evaluation and never overwrites or writes during WhatIf' {
            Set-Content $csv 'keep'
            { Export-PolicyReport @params -ReportPath $csv } | Should -Throw '*exists*'
            Get-Content $csv | Should -BeExactly 'keep'
            { Export-PolicyReport @params -ReportPath "Env:wrong.csv" } | Should -Throw '*file system*'
            { Export-PolicyReport @params -ReportPath "$dir/absent/test.csv" } | Should -Throw '*folder*'
            { Export-PolicyReport @params -ReportPath "$dir/wrong.txt" } | Should -Throw '*csv*'
            foreach ($path in "$dir/empty","$dir/absent") {
                { Export-PolicyReport $def $html -TemplatePath $path } | Should -Throw
                { Export-PolicyReport $def $html -TemplatePath "$dir/local" -CandidatePath "$dir/first",$path } | Should -Throw
            }
            Export-PolicyReport @params -ReportPath $html -WhatIf
            Test-Path $html | Should -BeFalse
            Should -Invoke Confirm-Environment -Times 0
        }
    }
}
