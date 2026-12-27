@{
    RootModule = 'WinPolicy.psm1'
    ModuleVersion = '1.0.0'
    GUID = 'cc3c0b5a-38ba-4534-b4d1-3be1f7e46717'
    PowerShellVersion = '5.1'
    FunctionsToExport = @('Test-LocalPolicy','Backup-LocalPolicy','Set-LocalPolicy','Restore-LocalPolicy','Export-GpoBackup','Export-PolicyReport','Find-PolicyDrift')
    CmdletsToExport = @()
    AliasesToExport = @()
    VariablesToExport = @()
}
