#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Run this integration test only on a disposable GitHub-hosted Windows runner.'
}
$root = Join-Path $env:RUNNER_TEMP ('aislite-controller-' + [guid]::NewGuid().ToString('N'))
$task = Split-Path -Leaf $root
$private = Join-Path $root 'private'
[void][IO.Directory]::CreateDirectory($private)
$node = (Get-Command node.exe).Source
$fixture = Join-Path $root 'fixture.js'
$probe = Join-Path $root 'probe.exe'
$controllerPort = 19090
$proxyPort = 17892
if (Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort $controllerPort,$proxyPort -State Listen -ErrorAction SilentlyContinue) {
    throw 'A fixture port is already in use.'
}

try {
    $javascript = @"
const http = require('node:http');
http.createServer((request, response) => {
  if (request.url !== '/configs' || request.headers.authorization !== 'Bearer fixture-token') {
    response.writeHead(403);
    response.end();
    return;
  }
  response.end(JSON.stringify({ test: true }));
}).listen($controllerPort, '127.0.0.1');
http.createServer((request, response) => response.end()).listen($proxyPort, '127.0.0.1');
"@
    [IO.File]::WriteAllText($fixture, $javascript)
    $action = New-ScheduledTaskAction -Execute $node -Argument ('"' + $fixture + '"') -WorkingDirectory $root
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal | Out-Null
    Start-ScheduledTask -TaskName $task
    $deadline = [DateTime]::UtcNow.AddSeconds(25)
    do {
        $listeners = @(Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort $controllerPort,$proxyPort -State Listen -ErrorAction SilentlyContinue)
        if ($listeners.Count -ne 2) { Start-Sleep -Milliseconds 250 }
    } until ($listeners.Count -eq 2 -or [DateTime]::UtcNow -gt $deadline)
    if ($listeners.Count -ne 2) { throw 'LocalSystem controller fixture did not start.' }
    $config = [ordered]@{
        proxy_port = $proxyPort; controller_port = $controllerPort; gateway_port = 17891
        approved_ip = '1.1.1.1'; approved_node = 'fixture'; controller_secret = 'fixture-token'
        flclash_config_file = $fixture; claude_exe = $node; require_tun = $true
        flclash_exe = $node; flclash_sha256 = (Get-FileHash -LiteralPath $node).Hash.ToLowerInvariant()
        flclash_service = $true
        task_user_sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    }
    $configPath = Join-Path $private 'config.json'
    [IO.File]::WriteAllText($configPath, ($config | ConvertTo-Json))
    $gxx = (Get-Command g++.exe).Source
    & $gxx -std=c++20 -Os -static -municode (Join-Path $PSScriptRoot 'native_controller_probe.cpp') -o $probe -lws2_32 -liphlpapi -lbcrypt -ladvapi32 -lwinhttp
    if ($LASTEXITCODE) { throw 'Controller fixture build failed.' }
    & $probe $root
    if ($LASTEXITCODE) { throw 'Native controller did not authenticate the live Session 0 fixture.' }
    Write-Host 'LocalSystem Session 0 controller passed authenticated request on its verified connection.'
} finally {
    if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $task
        Unregister-ScheduledTask -TaskName $task -Confirm:$false
    }
}
