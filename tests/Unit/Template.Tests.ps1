Import-Module "$PSScriptRoot/../../src/WinPolicy/WinPolicy.psd1" -Force

InModuleScope WinPolicy {
    Describe 'Administrative templates' {
        BeforeAll {
            function New-TemplateItem($Name, $Key='Lab', $Scope='computer') {
                [pscustomobject]@{id=$Name; type='registry'; key=$Key; name=$Name; scope=$Scope}
            }
            function Get-FixtureMatch {
                [CmdletBinding()]
                param($Items, $Culture='en-US')
                Get-TemplateMap $Items (Get-TemplateFile $dir) $Culture
            }
        }
        BeforeEach {
            $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            foreach ($culture in 'en-US','fr-FR') { [void][IO.Directory]::CreateDirectory("$dir/$culture") }
        }

        It 'matches names without case in different namespaces and applies class to each scope' {
            [IO.File]::WriteAllText("$dir/Blue.admx", @'
<policies xmlns="urn:blue">
  <policy class="Machine" key="LAB" valueName="alpha"/>
  <policy class="User" key="lab" valueName="beta"/>
</policies>
'@)
            [IO.File]::WriteAllText("$dir/Green.admx", @'
<?xml version="1.0" encoding="unicode"?>
<x:policies xmlns:x="urn:green"><x:policy class="Both" key="Lab" valueName="Gamma"/></x:policies>
'@, [Text.Encoding]::Unicode)
            foreach ($scope in 'user','computer') {
                $items = foreach ($name in 'Alpha','Beta','Gamma') { New-TemplateItem $name Lab $scope }
                $map = Get-FixtureMatch $items
                $map.Count | Should -Be 2
                $map.ContainsKey('Alpha') | Should -Be ($scope -eq 'computer')
                $map.ContainsKey('Beta') | Should -Be ($scope -eq 'user')
                $map.Gamma.File | Should -BeExactly 'Green.admx'
            }
        }

        It 'ignores a trailing backslash in the template key' {
            Set-Content "$dir/Tail.admx" '<policy class="Both" key="Lab\"><elements><decimal valueName="A"/><text key="Deep\Lab\" valueName="B"/></elements></policy>'
            $map = Get-FixtureMatch @((New-TemplateItem A),(New-TemplateItem B 'Deep\Lab'))
            $map.Count | Should -Be 2
        }

        It 'resolves element keys, lists and the nearest defaultKey with literal prefixes' {
            Set-Content "$dir/Fields.admx" -Encoding UTF8 -Value @'
<policy class="Both" key="Lab" xmlns="urn:fields">
  <elements>
    <decimal valueName="D"/><longDecimal valueName="Long"/><text key="Extra" valueName="Text"/>
    <multiText valueName="Multi"/><boolean valueName="Bool">
      <trueList><item valueName="Yes"/></trueList><falseList><item key="Extra" valueName="No"/></falseList>
    </boolean>
    <enum valueName="Choice" defaultKey="Outer"><item><valueList defaultKey="Inner"><item valueName="Pick"/></valueList></item></enum>
    <list key="Any"/><list valuePrefix="L.*"/>
  </elements>
  <enabledList defaultKey="Extra"><item valueName="On"/><item key="Lab" valueName="Override"/></enabledList>
  <disabledList><item valueName="Off"/></disabledList>
</policy>
'@
            $items = @(
                foreach ($name in 'D','Long','Multi','Bool','Choice','Override','Off','Yes','l.*a','Loose','Text') {
                    New-TemplateItem $name
                }
                New-TemplateItem On Extra
                New-TemplateItem No Extra
                New-TemplateItem Pick Inner
                New-TemplateItem Arbitrary Any
                New-TemplateItem Nested 'Any\Child'
            )
            $map = Get-FixtureMatch $items
            $map.Count | Should -Be 13
            foreach ($name in 'Loose','Text','Nested') { $map.ContainsKey($name) | Should -BeFalse }
            (Get-FixtureMatch (New-TemplateItem Text Extra)).Text.File | Should -Be 'Fields.admx'
        }

        It 'prefers policy, element, item and list in that order before file and document order' {
            Set-Content "$dir/D.admx" '<policy class="Both" key="Lab" valueName="A"/>'
            Set-Content "$dir/C.admx" @'
<policy class="Both" key="Lab"><elements><text valueName="A"/><decimal valueName="B"/></elements></policy>
'@
            Set-Content "$dir/B.admx" @'
<policy class="Both" key="Lab"><enabledList><item valueName="B"/><item valueName="C"/></enabledList></policy>
'@
            Set-Content "$dir/A.admx" @'
<policies>
  <policy class="Both" key="Lab" displayName="$(string.first)"><elements><list/></elements></policy>
  <policy class="Both" key="Lab"><elements><list/></elements></policy>
</policies>
'@
            Set-Content "$dir/E.admx" '<policy class="Both" key="Lab"><elements><list/></elements></policy>'
            Set-Content "$dir/en-US/A.adml" '<string id="first">Winner</string>'
            $map = Get-FixtureMatch @('A','B','C','D' | ForEach-Object { New-TemplateItem $_ })
            $map.A.File,$map.B.File,$map.C.File,$map.D.File -join ',' | Should -Be 'D.admx,C.admx,B.admx,A.admx'
            $map.D.Name | Should -BeExactly 'Winner'
        }

        It 'falls back per string and per file, normalizes whitespace and ignores unrelated resources' {
            Set-Content "$dir/Tree.admx" @'
<policies>
  <policy class="Both" key="Lab" valueName="Oak" displayName="$(string.O)"/>
  <policy class="Both" key="Lab" valueName="Ash" displayName="$(string.A)"/>
  <policy class="Both" key="Lab" valueName="Elm" displayName="$(string.E)"/>
</policies>
'@
            Set-Content "$dir/Other.admx" '<policy class="Both" key="Elsewhere" valueName="Oak" displayName="$(string.O)"/>'
            Set-Content "$dir/en-US/Other.adml" '<broken>'
            Set-Content "$dir/en-US/Tree.adml" '<strings><string id="O">Oak</string><string id="A">Ash</string></strings>'
            [IO.File]::WriteAllText("$dir/fr-FR/Tree.adml", @'
<?xml version="1.0" encoding="unicode"?>
<strings xmlns="urn:tree"><string id="O">  Grand
    arbre   </string></strings>
'@, [Text.Encoding]::Unicode)
            $items = foreach ($name in 'Oak','Ash','Elm') { New-TemplateItem $name }
            $map = Get-FixtureMatch $items fr-FR -WarningAction Stop
            $map.Oak.Name | Should -BeExactly 'Grand arbre'
            $map.Ash.Name | Should -BeExactly 'Ash'
            $map.Elm.Name | Should -BeNullOrEmpty
            (Get-FixtureMatch $items de-DE).Oak.Name | Should -BeExactly 'Oak'
        }

        It 'warns with each bad file name once and continues after malformed XML or DTDs' {
            Set-Content "$dir/Bad.admx" '<broken>'
            Set-Content "$dir/Dtd.admx" '<!DOCTYPE policy><policy class="Both" key="Lab" valueName="One"/>'
            Set-Content "$dir/Good.admx" '<policy class="Both" key="Lab" displayName="$(string.X)"><elements><list/></elements></policy>'
            Set-Content "$dir/fr-FR/Good.adml" '<!DOCTYPE string><string id="X">Bad</string>'
            Set-Content "$dir/en-US/Good.adml" '<string id="X">Good</string>'
            $items = @((New-TemplateItem One),(New-TemplateItem Two))
            $map = Get-TemplateMap $items (Get-TemplateFile $dir) fr-FR -WarningVariable warnings
            $map.One.Name | Should -Be 'Good'
            $map.Two.Name | Should -Be 'Good'
            @($warnings).Count | Should -Be 3
            foreach ($file in 'Bad.admx','Dtd.admx','Good.adml') { "$warnings" | Should -Match $file }
        }

        It 'requires at least one ADMX directly in each folder' {
            Set-Content "$dir/en-US/Nested.admx" '<policies/>'
            { Get-TemplateFile $dir } | Should -Throw '*ADMX*'
            { Get-TemplateFile "$dir/absent" } | Should -Throw
        }
    }
}
