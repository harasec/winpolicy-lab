# At each start of a domain controller, wake the SSM agent if it went to sleep. Run this before the first restart.
# A controller that starts alone finds no names until its own DNS service runs, after about 45 seconds. An agent
# that asks earlier sleeps for 20 minutes. Leave an agent alone that is awake: it may be running a command.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$script = {
    $sleep = Get-Item "$env:ProgramData\Amazon\SSM\Logs\hibernate.log" -ErrorAction SilentlyContinue
    if ($sleep -and $sleep.LastWriteTime -gt (Get-CimInstance Win32_OperatingSystem).LastBootUpTime) {
        Restart-Service AmazonSSMAgent -Force
    }
}
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script.ToString()))
$powershell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$trigger = New-ScheduledTaskTrigger -AtStartup
$trigger.Delay = 'PT90S'
$task = @{
    TaskName = 'WinPolicyLabAgent'
    Trigger = $trigger
    Action = New-ScheduledTaskAction -Execute $powershell -Argument "-NoProfile -NonInteractive -EncodedCommand $encoded"
    User = 'SYSTEM'
    RunLevel = 'Highest'
    Force = $true
}
[void](Register-ScheduledTask @task)
"$env:COMPUTERNAME wakes a sleeping SSM agent 90 seconds after each start"
