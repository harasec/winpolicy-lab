[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$uri = 'https://download.microsoft.com/download/8/5/C/85C25433-A1B0-4FFA-9429-7E023E7DA8D8/LGPO.zip'
$zipHash = 'cb7159d134a0a1e7b1ed2ada9a3ce8ce8f4de391d14403d55438af824247cc55'
$exeHash = '0c97f29543418b30340c4ff5d930d31e6196dd59c2cc74b6b890fa7b90c910c7'
$temp = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$previous = [Net.ServicePointManager]::SecurityProtocol
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    [void][IO.Directory]::CreateDirectory($temp)
    $zip = Join-Path $temp 'LGPO.zip'
    Invoke-WebRequest -Uri $uri -OutFile $zip -UseBasicParsing
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $zipHash) {
        throw 'LGPO.zip SHA256 mismatch.'
    }
    Expand-Archive -LiteralPath $zip -DestinationPath "$temp/extracted"
    $exe = Join-Path $temp 'extracted/LGPO_30/LGPO.exe'
    if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $exeHash) {
        throw 'LGPO.exe SHA256 mismatch.'
    }
    [void][IO.Directory]::CreateDirectory("$PSScriptRoot/bin")
    Copy-Item -LiteralPath $exe -Destination "$PSScriptRoot/bin/LGPO.exe" -Force
} finally {
    [Net.ServicePointManager]::SecurityProtocol = $previous
    if ([IO.Directory]::Exists($temp)) { [IO.Directory]::Delete($temp,$true) }
}
