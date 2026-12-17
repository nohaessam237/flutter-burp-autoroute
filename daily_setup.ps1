# Copyright (c) 2026 Nyxarion. All rights reserved.
<#
  daily_setup.ps1 - per-session setup driven by config.json.

  Steps:
    1 device serial
    2 app uid
    3 per-uid iptables redirects
    4 optional dns dnat and relay
    5 adb reverse tunnels
    6 optional ipv6 disable on device
    7 burp listener check and tunnel smoke test
    8 configured tcp relays

  Run: powershell -ExecutionPolicy Bypass -File daily_setup.ps1 [-Config .\config.json]
#>

param(
    [string]$Config = '.\config.json'
)

$ErrorActionPreference = 'Continue'

$cfgPath = $Config
if (-not [System.IO.Path]::IsPathRooted($cfgPath)) {
    $cfgPath = Join-Path $PSScriptRoot $cfgPath
}
if (-not (Test-Path -LiteralPath $cfgPath -PathType Leaf)) {
    Write-Host 'config.json not found - copy config.example.json to config.json and edit it'
    exit 1
}
try {
    $cfg = Get-Content -LiteralPath $cfgPath -Raw | ConvertFrom-Json
} catch {
    Write-Host "could not parse config: $cfgPath" -ForegroundColor Red
    exit 1
}

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$pkg = [string]$cfg.package
if (-not $pkg) { Write-Host 'package missing in config.json' -ForegroundColor Red; exit 1 }

$ports = @()
if ($cfg.ports) {
    $ports = @($cfg.ports | ForEach-Object { [int]$_ } | Where-Object { $_ -gt 0 } | Select-Object -Unique)
}
if ($ports.Count -eq 0) { Write-Host 'ports missing in config.json' -ForegroundColor Red; exit 1 }

$lowPortTarget = 8080
if ($cfg.low_port_target) { $lowPortTarget = [int]$cfg.low_port_target }

$dnsEnabled = $false
if ($cfg.dns) { $dnsEnabled = [bool]$cfg.dns.enabled }
$zone = ''
$probeHost = ''
$dnsUpstreams = @()
if ($dnsEnabled) {
    $zone = [string]$cfg.dns.zone
    if (-not $zone) { Write-Host 'dns.zone missing in config.json' -ForegroundColor Red; exit 1 }
    $probeHost = [string]$cfg.dns.probe_host
    if (-not $probeHost) { $probeHost = $zone }
    if ($cfg.dns.upstreams) {
        $dnsUpstreams = @($cfg.dns.upstreams | ForEach-Object { [string]$_ } | Where-Object { $_ })
    }
}

$relays = @()
if ($cfg.relays) { $relays = @($cfg.relays) }

$adbExe = 'adb'
if ($env:ADB) { $adbExe = $env:ADB }

function Test-TcpPort([string]$TargetHost, [int]$Port) {
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $c.Connect($TargetHost, $Port)
        $ok = $c.Connected
        $c.Close()
        return $ok
    } catch { return $false }
}

function Test-DnsRelay([string]$Name, [string]$Ip) {
    try {
        $ans = Resolve-DnsName -Name $Name -Server 127.0.0.1 -Type A -DnsOnly -QuickTimeout -ErrorAction Stop
        return (@($ans | Where-Object { $_.IPAddress -eq $Ip }).Count -gt 0)
    } catch { return $false }
}

function Get-LanIp {
    $allIp = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' }
    $lanCandidates = $allIp | Where-Object {
        $_.IPAddress -match '^(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.)' -and
        $_.InterfaceAlias -notmatch 'VPN|WireGuard|VMware|VirtualBox|Loopback|vEthernet|Bluetooth|Tailscale|ZeroTier'
    }
    if (-not $lanCandidates) {
        $lanCandidates = $allIp | Where-Object { $_.IPAddress -match '^(192\.168\.|10\.|172\.)' }
    }
    $wifi = $lanCandidates | Where-Object { $_.InterfaceAlias -match 'Wi-?Fi|WLAN|Wireless' } | Select-Object -First 1
    if ($wifi) { return $wifi.IPAddress }
    if ($lanCandidates) { return @($lanCandidates)[0].IPAddress }
    return ''
}

function Remove-DeviceRule([string]$RuleSpec) {
    & $adbExe -s $serial shell su -M -c "while iptables -t nat -D OUTPUT $RuleSpec 2>/dev/null; do :; done" 2>$null | Out-Null
}

# 1. device
$devOut = & $adbExe devices 2>$null
$attached = @()
foreach ($line in $devOut) {
    if ($line -match '^\s*(\S+)\s+device\s*$') { $attached += $Matches[1] }
}
$serialCfg = [string]$cfg.serial
if ($serialCfg) {
    if ($attached -notcontains $serialCfg) {
        Write-Host "device $serialCfg not attached" -ForegroundColor Red
        exit 1
    }
    $serial = $serialCfg
} elseif ($attached.Count -eq 1) {
    $serial = $attached[0]
} elseif ($attached.Count -eq 0) {
    Write-Host 'no adb device attached' -ForegroundColor Red
    exit 1
} else {
    Write-Host 'multiple adb devices attached - set serial in config.json' -ForegroundColor Red
    exit 1
}
Write-Host "device serial: $serial" -ForegroundColor Cyan

# 2. app uid
$uidLine = & $adbExe -s $serial shell "dumpsys package $pkg 2>/dev/null" | Select-String -Pattern 'userId=(\d+)' | Select-Object -First 1
if (-not $uidLine) {
    Write-Host "package $pkg not installed on device" -ForegroundColor Red
    exit 1
}
$uid = [int]$uidLine.Matches[0].Groups[1].Value
Write-Host "app uid: $uid"

# 3. iptables rules
$rules = & $adbExe -s $serial shell su -M -c 'iptables -t nat -S OUTPUT'
$rulesText = ($rules | Out-String)
$needApply = $false
foreach ($p in $ports) {
    $target = if ($p -eq 443) { $lowPortTarget } else { $p }
    $pat = "--uid-owner\s+$uid\b.*--dport\s+$p\b.*--to-ports\s+$target\b"
    $count = ([regex]::Matches($rulesText, $pat)).Count
    if ($count -ne 1) { $needApply = $true }
}
if ($needApply) {
    Write-Host 'iptables redirects missing or stale - re-applying...' -ForegroundColor Yellow
    foreach ($p in $ports) {
        $target = if ($p -eq 443) { $lowPortTarget } else { $p }
        Remove-DeviceRule "-p tcp -m owner --uid-owner $uid -m tcp --dport $p -j REDIRECT --to-ports $target"
    }
    foreach ($p in $ports) {
        $target = if ($p -eq 443) { $lowPortTarget } else { $p }
        & $adbExe -s $serial shell su -M -c "iptables -t nat -A OUTPUT -p tcp -m owner --uid-owner $uid -m tcp --dport $p -j REDIRECT --to-ports $target" 2>$null | Out-Null
    }
}
& $adbExe -s $serial shell su -M -c 'iptables -t nat -S OUTPUT' | Select-String 'REDIRECT|DNAT' | ForEach-Object { Write-Host "  rule: $_" }

# 4. dns
if ($dnsEnabled) {
    $lanIp = [string]$cfg.lan_ip
    if (-not $lanIp -or $lanIp -eq 'auto') { $lanIp = Get-LanIp }
    if (-not $lanIp) {
        Write-Host 'could not pick a LAN IP - set lan_ip in config.json' -ForegroundColor Red
        exit 1
    }
    Write-Host "lan ip used by the device: $lanIp"
    $dnsRule = "-p udp -m udp --dport 53 -j DNAT --to-destination ${lanIp}:53"
    $hasDns = ($rulesText -match "--dport\s+53.*DNAT\s+--to-destination\s+$([regex]::Escape("${lanIp}:53"))")
    if (-not $hasDns) {
        Write-Host "dns dnat to $lanIp missing - re-applying..." -ForegroundColor Yellow
        Remove-DeviceRule $dnsRule
        & $adbExe -s $serial shell su -M -c "iptables -t nat -A OUTPUT $dnsRule" 2>$null | Out-Null
    }
    $dnsOk = Test-DnsRelay $probeHost $lanIp
    if ($dnsOk) {
        Write-Host "dns relay answering for $zone" -ForegroundColor Green
    } else {
        Write-Host 'dns relay not answering - starting...' -ForegroundColor Yellow
        $logDir = Join-Path $here 'logs'
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        $logPath = Join-Path $logDir 'dns_relay.log'
        $argLine = "--ip $lanIp --zones $zone --log `"$logPath`""
        if ($dnsUpstreams.Count -gt 0) { $argLine += " --upstreams " + ($dnsUpstreams -join ',') }
        Start-Process -WindowStyle Hidden -FilePath (Join-Path $here 'start_dns.cmd') -ArgumentList $argLine -WorkingDirectory $here
        for ($i = 1; $i -le 2; $i++) {
            Start-Sleep -Seconds 3
            if (Test-DnsRelay $probeHost $lanIp) { $dnsOk = $true; break }
        }
        if ($dnsOk) {
            Write-Host "  dns relay running (attempt $i)" -ForegroundColor Green
        } else {
            Write-Host '  dns relay failed to start - run start_dns.cmd manually to see the error' -ForegroundColor Red
        }
    }
}

# 5. adb reverse
$reversePorts = @($ports + $lowPortTarget | Select-Object -Unique)
foreach ($p in $reversePorts) {
    & $adbExe -s $serial reverse "tcp:$p" "tcp:$p" | Out-Null
}
Write-Host 'adb reverse tunnels:'
& $adbExe -s $serial reverse --list | ForEach-Object { Write-Host "  $_" }

# 6. ipv6
if ([bool]$cfg.disable_ipv6_on_device) {
    # dns dnat is ipv4-only; disable ipv6 on wlan0 so android does not prefer an ipv6 resolver.
    & $adbExe -s $serial shell su -M -c 'sysctl -w net.ipv6.conf.wlan0.disable_ipv6=1' 2>$null | Out-Null
    $dnsNow = & $adbExe -s $serial shell "dumpsys connectivity | grep -o -m 1 'DnsAddresses: \[[^]]*\]'"
    Write-Host "  resolver set: $dnsNow"
}

# 7. burp check and smoke test
$burpPorts = @((@($ports | ForEach-Object { if ($_ -eq 443) { $lowPortTarget } else { $_ } }) + $lowPortTarget) | Select-Object -Unique)
$missing = @()
foreach ($p in $burpPorts) {
    if (-not (Test-TcpPort '127.0.0.1' $p)) { $missing += $p }
}
$burpList = $burpPorts -join '/'
if ($missing.Count -gt 0) {
    Write-Host "Burp listeners not reachable on $burpList - start Burp." -ForegroundColor Red
} else {
    Write-Host "  Burp reachable on 127.0.0.1:$burpList" -ForegroundColor Green
}
Write-Host 'Tunnel path test (tablet -> adb reverse -> laptop):'
foreach ($p in $burpPorts) {
    $r = & $adbExe -s $serial shell "echo x | timeout 3 nc -w 2 127.0.0.1 $p; echo rc=`$?"
    if ($r -match 'rc=0') { Write-Host "  port $p : OK" -ForegroundColor Green }
    else { Write-Host "  port $p : FAILED" -ForegroundColor Red }
}

# 8. relays
if ($relays.Count -eq 0) {
    Write-Host 'no tcp relays configured'
} else {
    $logDir = Join-Path $here 'logs'
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    foreach ($r in $relays) {
        $listenSpec = [string]$r.listen
        if (-not $listenSpec) { continue }
        if ($listenSpec -notmatch ':') { $listenSpec = "0.0.0.0:$listenSpec" }
        $target = [string]$r.target
        if (-not ($listenSpec -match '(\d+)$') -or -not $target) {
            Write-Host "  relay entry invalid: $($r.listen) -> $target" -ForegroundColor Red
            continue
        }
        $listenPort = [int]$Matches[1]
        if (Test-TcpPort '127.0.0.1' $listenPort) {
            Write-Host "  relay listening on $listenSpec -> $target"
            continue
        }
        Write-Host "relay $listenSpec -> $target not running - starting..." -ForegroundColor Yellow
        $relayLog = Join-Path $logDir 'relay.log'
        $relayArgs = "--listen $listenSpec --target $target --log `"$relayLog`""
        $started = $false
        for ($i = 1; $i -le 2; $i++) {
            Start-Process -WindowStyle Hidden -FilePath (Join-Path $here 'start_relay.cmd') -ArgumentList $relayArgs -WorkingDirectory $here
            Start-Sleep -Seconds 2
            if (Test-TcpPort '127.0.0.1' $listenPort) { $started = $true; break }
        }
        if ($started) { Write-Host "  relay running (attempt $i)" -ForegroundColor Green }
        else { Write-Host "  relay $listenSpec FAILED to start - run start_relay.cmd manually to see the error" -ForegroundColor Red }
    }
}

Write-Host "`ndone. open the app - traffic in Burp means the path is live."
