$ErrorActionPreference = 'Stop'
$report = 'http://172.17.0.1:31081/result'
function Send-Stage($text) {
    & curl.exe --noproxy '*' --connect-timeout 4 --max-time 8 -fsS -X POST --data-binary $text $report | Out-Null
}
function Assert-Condition($ok, [string]$message) { if (-not $ok) { throw $message } }
function Get-LockCount {
    $state = & "$runtime\bin\wfp_guard.exe" status-lock | ConvertFrom-Json
    Assert-Condition ($LASTEXITCODE -eq 0) 'WFP status-lock command failed.'
    return $state.filters
}
try {
    Assert-Condition ($env:COMPUTERNAME -eq 'AISLITE-LAB' -and $env:USERNAME -eq 'AISLiteLab') 'Expected isolated guest and user.'
    $runtime = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'AI Switcher Lite'
    $stage = Join-Path $PSScriptRoot 'pr'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    Assert-Condition ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'Harness is not elevated.'
    Send-Stage 'STAGE isolated administrator logon proven'

    Add-Type -TypeDefinition @"
using System;
using System.Diagnostics;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class AcceptanceProcess {
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr p, uint mask, out IntPtr token);
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool GetTokenInformation(IntPtr t, int kind, IntPtr p, int size, out int used);
  [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);
  [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthority(IntPtr sid, uint index);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr process);
  public static int[] Describe(Process process) {
    IntPtr token;
    if (!OpenProcessToken(process.Handle, 8, out token)) throw new Win32Exception();
    IntPtr data = IntPtr.Zero;
    try {
      int size;
      GetTokenInformation(token, 25, IntPtr.Zero, 0, out size);
      data = Marshal.AllocHGlobal(size);
      if (!GetTokenInformation(token, 25, data, size, out size)) throw new Win32Exception();
      IntPtr sid = Marshal.ReadIntPtr(data);
      uint index = (uint)(Marshal.ReadByte(GetSidSubAuthorityCount(sid)) - 1);
      int integrity = Marshal.ReadInt32(GetSidSubAuthority(sid, index));
      if (!GetTokenInformation(token, 18, data, sizeof(int), out size)) throw new Win32Exception();
      int kind = Marshal.ReadInt32(data);
      if (!GetTokenInformation(token, 20, data, sizeof(int), out size)) throw new Win32Exception();
      return new int[] { integrity, kind, Marshal.ReadInt32(data) };
    } finally {
      if (data != IntPtr.Zero) Marshal.FreeHGlobal(data);
      CloseHandle(token);
    }
  }
}
"@
    $self = [AcceptanceProcess]::Describe((Get-Process -Id $PID))
    Assert-Condition ($self[1] -eq 2 -and $self[2] -eq 1) 'Guest administrator lacks a linked UAC token.'
    Send-Stage 'PASS linked UAC account available'

    $package = Join-Path $PSScriptRoot 'Claude.msix'
    Add-AppxPackage -Path $package
    $claude = Get-AppxPackage -Name Claude | Where-Object PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc' | Select-Object -First 1
    Assert-Condition ($null -ne $claude) 'Official MSIX did not register the expected Claude family.'
    $image = Join-Path $claude.InstallLocation 'app\claude.exe'
    Assert-Condition (Test-Path -LiteralPath $image -PathType Leaf) 'Expected Claude package executable is absent.'
    Send-Stage ('PASS Claude package ' + $claude.Version)
    $manifest = Get-AppxPackageManifest -Package $claude.PackageFullName
    $application = $manifest.SelectSingleNode('//*[local-name()="Application" and @Id="Claude"]')
    $aliasEntry = $application.SelectSingleNode('.//*[local-name()="ExecutionAlias" and @Alias="claude-desktop.exe"]')
    $imageAcl = (Get-Acl -LiteralPath $image).Sddl
    Assert-Condition ($aliasEntry -and $imageAcl.Contains('WIN://SYSAPPID') -and $imageAcl.Contains($claude.PackageFamilyName)) 'MSIX alias or package-identity execute rule differs from the diagnosed package.'
    Send-Stage 'PASS official MSIX advertises the execution alias and gates image execution by package identity'


    $coreHome = Join-Path $PSScriptRoot 'mihomo'
    New-Item -ItemType Directory -Path $coreHome -Force | Out-Null
    $yaml = Join-Path $coreHome 'config.yaml'
    $token = [Guid]::NewGuid().ToString('N')
    $yamlText = @"
mode: rule
ipv6: false
log-level: warning
external-controller: 127.0.0.1:9090
secret: $token
tun:
  enable: true
  device: AISLiteTun
  stack: system
  auto-route: true
  auto-detect-interface: true
  dns-hijack:
    - any:53
  route-exclude-address:
    - 172.17.0.1/32
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - 1.1.1.1
proxies:
  - name: Test-Exit
    type: socks5
    server: 172.17.0.1
    port: 31080
listeners:
  - name: ai-switcher-lite-in
    type: mixed
    listen: 127.0.0.1
    port: 17892
    udp: false
    proxy: Test-Exit
rules:
  - MATCH,DIRECT
"@
    [IO.File]::WriteAllText($yaml, $yamlText, [Text.UTF8Encoding]::new($false))
    $core = Start-Process -FilePath (Join-Path $PSScriptRoot 'mihomo.exe') -ArgumentList ('-d "' + $coreHome + '"') -WorkingDirectory $coreHome -RedirectStandardOutput "$coreHome\stdout.log" -RedirectStandardError "$coreHome\stderr.log" -PassThru
    $curlError = Join-Path $coreHome 'curl-error.log'
    $ip = $null
    $ip2 = $null
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    for ($i=0; $i -lt 12 -and -not $ip2; $i++) {
        Start-Sleep -Seconds 2
        $ip = & curl.exe --connect-timeout 4 --max-time 8 -fsS --proxy http://127.0.0.1:17892 https://api.ipify.org/ 2>$curlError
        if ($LASTEXITCODE -eq 0 -and $ip) {
            $ip2 = & curl.exe --connect-timeout 4 --max-time 8 -fsS --proxy http://127.0.0.1:17892 https://ipinfo.io/ip 2>$curlError
            if ($LASTEXITCODE -ne 0) { $ip2 = $null }
        }
    }
    $ErrorActionPreference = $previousPreference
    if (-not $ip2 -and (Test-Path -LiteralPath $curlError)) { Send-Stage ('DIAG curl: ' + (Get-Content -LiteralPath $curlError -Tail 1)) }
    Assert-Condition ($ip -and $ip2 -and $ip.Trim() -eq $ip2.Trim()) 'Guest proxy did not confirm the same IP at both endpoints.'
    Send-Stage 'PASS isolated TUN fixture and both public exit checks'

    $setup = Join-Path $stage 'windows\Setup-ClaudeGuard.ps1'
    & $setup -ApprovedIp $ip.Trim() -ApprovedNode Test-Exit -ControllerSecret $token -FlClashConfig $yaml
    Assert-Condition ($LASTEXITCODE -eq 0) 'Production setup returned an error.'
    & (Join-Path $stage 'windows\Verify-NativeTasks.ps1') | Out-Null
    Assert-Condition ($LASTEXITCODE -eq 0) 'Installed task verification failed.'
    $scheduled = New-Object -ComObject 'Schedule.Service'
    $scheduled.Connect()
    $task = $scheduled.GetFolder('\').GetTask('AISLite-Protected-Claude')
    $acl = [Security.AccessControl.RawSecurityDescriptor]::new($task.GetSecurityDescriptor(5))
    Assert-Condition ($acl.Owner.Value -eq 'S-1-5-32-544' -and $acl.DiscretionaryAcl.Count -eq 3) 'Task owner or ACL mismatch.'
    $lockCount = Get-LockCount
    Assert-Condition ($lockCount -gt 0) 'Installed WFP emergency lock is missing.'
    Send-Stage ("PASS elevated task installed with protected action and ACL, active lock filters=$lockCount")

    # Vary only the image path in the same API and desktop context.
    $managerImage = Join-Path $stage 'bin\AISLiteNative.exe'
    $aliasBuild = Join-Path $PSScriptRoot 'AISLiteAliasBuild.exe'
    Copy-Item -LiteralPath $managerImage -Destination $aliasBuild
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'AISLiteDirectControl.exe') -Destination $managerImage -Force
    & $setup -ApprovedIp $ip.Trim() -ApprovedNode Test-Exit -ControllerSecret $token -FlClashConfig $yaml
    Assert-Condition ($LASTEXITCODE -eq 0) 'Direct-path control setup failed.'
    & (Join-Path $stage 'Open-Claude.cmd')
    Assert-Condition ($LASTEXITCODE -eq 0) 'Direct-path control task request failed.'
    $managerLog = "$runtime\logs\native-lite.log"
    $deadline = [DateTime]::UtcNow.AddSeconds(65)
    $failedAndLocked = $false
    do {
        if (Test-Path -LiteralPath $managerLog) {
            $tail = (Get-Content -LiteralPath $managerLog -Tail 5) -join ' | '
            $failedAndLocked = $tail.Contains('protected app launch failed (5)') -and
                $tail.Contains('WFP locked; session ended') -and
                -not (Get-Process -Name AISLiteNative,AISLiteWatchdog -ErrorAction SilentlyContinue)
        }
        if (-not $failedAndLocked) { Start-Sleep -Milliseconds 750 }
    } until ($failedAndLocked -or [DateTime]::UtcNow -gt $deadline)
    Assert-Condition ($failedAndLocked -and (Get-LockCount) -eq $lockCount) 'Same-API direct-path control did not reproduce error 5 and relock.'
    Send-Stage 'PASS direct image failed with error 5 under identical API, token and working directory'

    Copy-Item -LiteralPath $aliasBuild -Destination $managerImage -Force
    & $setup -ApprovedIp $ip.Trim() -ApprovedNode Test-Exit -ControllerSecret $token -FlClashConfig $yaml
    Assert-Condition ($LASTEXITCODE -eq 0) 'MSIX alias setup failed.'
    & (Join-Path $stage 'Open-Claude.cmd')
    Assert-Condition ($LASTEXITCODE -eq 0) 'Scheduled launch request failed.'
    $deadline = [DateTime]::UtcNow.AddSeconds(70)
    do {
        $app = Get-Process -Name Claude -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $image } | Select-Object -First 1
        if (-not $app) { Start-Sleep -Milliseconds 400 }
    } until ($app -or [DateTime]::UtcNow -gt $deadline)
    Assert-Condition ($null -ne $app) 'The protected task never started the real Claude package.'
    $manager = Get-Process -Name AISLiteNative | Where-Object Path -eq "$runtime\bin\AISLiteNative.exe" | Select-Object -First 1
    Assert-Condition ($null -ne $manager) 'The protected native manager is absent.'
    $info = [AcceptanceProcess]::Describe($app)
    Assert-Condition ($info[0] -ge 8192 -and $info[0] -lt 12288 -and $info[1] -eq 3 -and $info[2] -eq 0 -and $app.SessionId -eq $manager.SessionId) 'Claude process token is not the filtered desktop token.'
    Assert-Condition ((Get-LockCount) -eq 0) 'WFP emergency lock was not released for the active guarded session.'
    Send-Stage ("PASS Claude started with IL=$($info[0]) elevationType=$($info[1]) elevated=$($info[2])")

    Assert-Condition ([AcceptanceProcess]::NtSuspendProcess($manager.Handle) -eq 0) 'Could not suspend the isolated manager.'
    Assert-Condition ($manager.WaitForExit(30000)) 'Watchdog did not terminate the stalled manager.'
    Assert-Condition ($manager.ExitCode -eq 3) 'Stalled manager did not exit via watchdog.'
    Assert-Condition ((Get-LockCount) -eq $lockCount) 'Watchdog did not restore all WFP lock filters.'
    Assert-Condition ([bool](Select-String -LiteralPath "$runtime\logs\native-lite.log" -SimpleMatch 'reapplied the WFP lock' -Quiet)) 'Watchdog lock recovery log is missing.'
    Send-Stage ("PASS watchdog restored $lockCount WFP lock filters after manager suspension")
    Send-Stage 'RESULT PASS'
} catch {
    if ($runtime -and (Test-Path -LiteralPath "$runtime\logs\native-lite.log")) {
        $recent = (Get-Content -LiteralPath "$runtime\logs\native-lite.log" -Tail 8) -join ' | '
        Send-Stage ('DIAG manager: ' + $recent)
    }
    Send-Stage ('FAIL ' + $_.Exception.Message + ' at ' + $_.InvocationInfo.ScriptLineNumber)
    throw
}
