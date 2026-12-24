$skip = $env:OS -ne 'Windows_NT' -or $env:WINPOLICY_INTEGRATION -ne '1'
Describe 'Local policy report' -Skip:$skip {
    BeforeAll {
        $root = (Resolve-Path "$PSScriptRoot/../..").Path
        $module = Import-Module "$root/src/WinPolicy/WinPolicy.psd1" -Force -PassThru
        $definition = "$root/policies/baseline.json"
        $items = Get-Content $definition -Raw -Encoding UTF8 | ConvertFrom-Json
    }

    It 'resolves the local Administrators group and keeps an unknown SID in the report' {
        (& $module { Get-AccountName 'S-1-5-32-544' }) | Should -Match '\\Administrators$'
        $row = & $module {
            $item = @{id='sample';type='right';value=@('S-1-5-21-1-2-3-4')}
            Get-ReportRow $item (Format-PolicyResult $item $null $null $false) @{}
        }
        $row.Desired[0] | Should -BeExactly 'S-1-5-21-1-2-3-4'
    }

    It 'reports every setting in both formats without changing machine policy' {
        $before = & $module { Get-LocalFileState 'registry.pol' }
        foreach ($extension in 'csv','html') {
            $path = Join-Path $TestDrive "baseline.$extension"
            $report = Export-PolicyReport $definition $path -TemplatePath 'C:\Windows\PolicyDefinitions'
            $after = & $module { Get-LocalFileState 'registry.pol' }
            $after.Exists | Should -Be $before.Exists
            $after.Hash | Should -BeExactly $before.Hash
            $report.Total | Should -Be $items.Count
        }
        $rows = @(Import-Csv "$TestDrive/baseline.csv" -Encoding UTF8)
        $rows.Id -join ',' | Should -BeExactly ($items.id -join ',')
        foreach ($row in $rows | Where-Object Type -eq registry) {
            $row.Display | Should -BeIn 'Template','Firewall','Missing'
            if ($row.Display -eq 'Template') {
                $row.Name | Should -Not -BeNullOrEmpty
                $row.TemplateFile | Should -Match '\.admx$'
            }
        }
        $html = [IO.File]::ReadAllText("$TestDrive/baseline.html")
        [regex]::Matches($html,'<tr class=').Count | Should -Be $items.Count
        foreach ($row in $rows) {
            $number = if ($row.Ref) { $row.Ref } else { $row.Id }
            $html | Should -Match ([regex]::Escape([Net.WebUtility]::HtmlEncode($number)))
        }
    }
}
