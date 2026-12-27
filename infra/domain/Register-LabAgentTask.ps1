# At each start of a domain controller, wake the SSM agent if it went to sleep. Run this before the first restart.
# A controller that starts alone finds no names until its own DNS service runs, after about 45 seconds. An agent
# that asks earlier sleeps for 20 minutes. Leave an agent alone that is awake: it may be running a command.
# Two controllers that start together wait for each other, and find names only after about two minutes. So wait
# until the name of Systems Manager resolves, because an agent that restarts too early goes to sleep again.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$script = {
    foreach ($try in 1..60) {
        if (Resolve-DnsName -Name ssm.ap-northeast-1.amazonaws.com -DnsOnly -ErrorAction SilentlyContinue) {
            $sleep = Get-Item "$env:ProgramData\Amazon\SSM\Logs\hibernate.log" -ErrorAction SilentlyContinue
            if ($sleep -and $sleep.LastWriteTime -gt (Get-CimInstance Win32_OperatingSystem).LastBootUpTime) {
                Restart-Service AmazonSSMAgent -Force
            }
            break
        }
        Start-Sleep -Seconds 10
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
"$env:COMPUTERNAME wakes a sleeping SSM agent after each start"
