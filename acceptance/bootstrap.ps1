$ErrorActionPreference = 'Stop'
$report = 'http://172.17.0.1:31081/result'
function Send-Stage($text) {
    & curl.exe --noproxy '*' --connect-timeout 4 --max-time 8 -fsS -X POST --data-binary $text $report | Out-Null
}
try {
    if ($env:COMPUTERNAME -ne 'AISLITE-LAB') { throw 'Unexpected acceptance guest hostname.' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $user = Get-LocalUser -Name 'AISLiteLab'
    if (-not $user) { throw 'Missing disposable interactive user.' }
    $policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $wasEnabled = (Get-ItemProperty -LiteralPath $policy -Name EnableLUA).EnableLUA -eq 1
    $action = New-ScheduledTaskAction -Execute "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + (Join-Path $PSScriptRoot 'guest.ps1') + '"')
    $principal = New-ScheduledTaskPrincipal -UserId $user.SID.Value -LogonType Interactive -RunLevel Highest
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user.Name
    Register-ScheduledTask -TaskName AISLiteAcceptance -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
    if ($wasEnabled) {
        Send-Stage 'STAGE guest booted with UAC enabled'
        Start-ScheduledTask -TaskName AISLiteAcceptance
    } else {
        Set-ItemProperty -LiteralPath $policy -Name EnableLUA -Value 1
        Send-Stage 'STAGE restarting disposable guest with UAC enabled'
        shutdown.exe /r /t 10
    }
} catch {
    Send-Stage ('FAIL bootstrap: ' + $_.Exception.Message)
    throw
}
