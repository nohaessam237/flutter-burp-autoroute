# Copyright (c) 2026 Nyxarion. All rights reserved.
#requires -Version 5.1
# keep adb reverses, hosts bind mount, ipv6 disable, and helper relays alive.
param(
    [Parameter(Mandatory = $true)][string]$Serial,
    [string]$Ports = '8080',
    [string]$Iface = 'wlan0',
    [string]$KitRoot = '',
    [string]$Zone = 'corp.local',
    [string]$LanIp = '',
    [switch]$DisableIpv6,
    [switch]$HostsMode,
    [int]$IntervalSeconds = 3
)

if (-not $KitRoot) { $KitRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path) }
if (-not $LanIp) {
    $allIp = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' }
    $cand = $allIp | Where-Object {
        $_.IPAddress -match '^(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.)' -and
        $_.InterfaceAlias -notmatch 'VPN|WireGuard|VMware|VirtualBox|Loopback|vEthernet|Bluetooth|Tailscale|ZeroTier'
    }
    if (-not $cand) { $cand = $allIp | Where-Object { $_.IPAddress -match '^(192\.168\.|10\.|172\.)' } }
    $wifi = $cand | Where-Object { $_.InterfaceAlias -match 'Wi-?Fi|WLAN|Wireless' } | Select-Object -First 1
    if ($wifi) { $LanIp = $wifi.IPAddress }
    elseif ($cand) { $LanIp = @($cand)[0].IPAddress }
}
$logDir = Join-Path $KitRoot 'logs'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$logFile = Join-Path $logDir 'keepalive.log'
$portList = @($Ports -split ',' | ForEach-Object { [int]$_.Trim() } | Where-Object { $_ -gt 0 } | Select-Object -Unique)

function KLog([string]$msg) {
    $line = (Get-Date -Format 'HH:mm:ss') + ' ' + $msg
    Write-Host $line
    try { Add-Content -Path $logFile -Value $line } catch { }
}

function Test-Tcp([int]$Port) {
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $iar = $c.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(800)) { $c.Close(); return $false }
        $c.EndConnect($iar)
        $ok = $c.Connected
        $c.Close()
        return $ok
    } catch { return $false }
}

function Start-Relay([string]$Listen, [string]$Target) {
    $script = Join-Path $KitRoot 'helpers\tcp_relay.py'
    Start-Process -WindowStyle Hidden -FilePath 'python' `
        -ArgumentList "`"$script`"", '--listen', $Listen, '--target', $Target, '--log', "`"$(Join-Path $logDir 'relay.log')`""
    KLog "started tcp_relay $Listen -> $Target"
}

$script:nextDnsTry = Get-Date
$script:lastLearn = Get-Date
$dnsFailures = 0
$relayRetry = @{}
$relayPorts = @{}

function Learn-Hosts {
    # Dynamic part: any hostname the app uses (URL) or fails to resolve
    # ("Failed host lookup") gets mapped to 127.0.0.1 on the device, so a
    # backend on another server (e.g. api.internal:9000) starts working
    # without re-running the whole setup.
    $raw = adb -s $Serial shell 'logcat -d -t 800 -v brief' 2>$null | Out-String
    if (-not $raw) { return }
    $names = @()
    $rx = [regex]'https?://([A-Za-z0-9][A-Za-z0-9\.\-]*)(?::(\d+))?'
    foreach ($m in $rx.Matches($raw)) {
        $h = $m.Groups[1].Value.ToLower(); $p = 443
        if ($m.Groups[2].Success) { $p = [int]$m.Groups[2].Value }
        if ($h -match '^(127\.|localhost)' -or $h -match 'gstatic|googleapis|google\.com|firebase|crashlytics|facebook|app-measurement') { continue }
        if ($p -ne 443 -and $p -ne 80) { $names += $h }
        elseif ($h.EndsWith('.' + $Zone) -or $h -eq $Zone) { $names += $h }
    }
    foreach ($line in ($raw -split "`r?`n")) {
        if ($line -match "Failed host lookup: '([^']+)'") {
            $h = $Matches[1].ToLower()
            if ($h -notmatch '^(127\.|localhost)') { $names += $h }
        }
    }
    $names = @($names | Select-Object -Unique)
    if ($names.Count -eq 0) { return }
    $localHosts = Join-Path $KitRoot 'state\hosts'
    $existing = @()
    if (Test-Path $localHosts) { $existing = @(Get-Content $localHosts) }
    $have = @{}
    foreach ($l in $existing) { if ($l -match '^\s*127\.0\.0\.1\s+(\S+)') { $have[$Matches[1].ToLower()] = $true } }
    $new = @($names | Where-Object { -not $have.ContainsKey($_) })
    if ($new.Count -eq 0) { return }
    foreach ($n in $new) { $existing += "127.0.0.1 $n" }
    [System.IO.File]::WriteAllText($localHosts, ($existing -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))
    adb -s $Serial push $localHosts /data/local/tmp/rig/hosts.new 2>$null | Out-Null
    adb -s $Serial shell "su -M -c 'cat /data/local/tmp/rig/hosts.new > /data/local/tmp/rig/hosts'" 2>$null | Out-Null
    KLog ("learned new host(s): " + ($new -join ', '))
}

KLog "keepalive up: serial=$Serial ports=$($portList -join ',') iface=$Iface zone=$Zone lan=$LanIp ipv6fix=$DisableIpv6 hosts=$HostsMode"

while ($true) {
    try {
        $state = (adb -s $Serial get-state 2>$null)
        if ($state -eq 'device') {
            $have = adb -s $Serial reverse --list 2>$null
            foreach ($p in $portList) {
                if (-not ($have -match "tcp:$p tcp:$p")) {
                    adb -s $Serial reverse "tcp:$p" "tcp:$p" 2>$null | Out-Null
                    KLog "re-added adb reverse tcp:$p"
                }
            }

            # hosts mode: re-apply the bind mount after a reboot / USB cycle
            if ($HostsMode) {
                $stage = '/data/local/tmp/rig/hosts'
                $localHosts = Join-Path $KitRoot 'state\hosts'
                if (Test-Path $localHosts) {
                    $ia = (adb -s $Serial shell "stat -c %i /system/etc/hosts" 2>$null | Out-String).Trim()
                    $ib = (adb -s $Serial shell "stat -c %i $stage" 2>$null | Out-String).Trim()
                    if (-not ($ia -match '^\d+$' -and $ia -eq $ib)) {
                        adb -s $Serial push $localHosts $stage 2>$null | Out-Null
                        adb -s $Serial shell "su -M -c 'chmod 644 $stage; chcon u:object_r:system_file:s0 $stage; mount --bind $stage /system/etc/hosts'" 2>$null | Out-Null
                        KLog 're-applied hosts bind mount'
                    }
                }
                if (((Get-Date) - $script:lastLearn).TotalSeconds -ge 10) {
                    Learn-Hosts
                    $script:lastLearn = Get-Date
                }
            }
        }

        # IPv6 DNS from the router hijacks resolution; our DNAT is IPv4-only.
        if ($DisableIpv6) {
            adb -s $Serial shell "su -M -c 'sysctl -w net.ipv6.conf.$Iface.disable_ipv6=1'" 2>$null | Out-Null
        }

        # DNS relay health (real query, random name so nothing is cached)
        if (-not $HostsMode) {
            $dnsOk = $false
            try {
                $probe = 'probe' + (Get-Random -Maximum 100000) + '.' + $Zone
                $ans = Resolve-DnsName -Name $probe -Server 127.0.0.1 -Type A -DnsOnly -QuickTimeout -ErrorAction Stop
                $dnsOk = @($ans | Where-Object { $_.IPAddress -eq $LanIp }).Count -gt 0
            } catch { $dnsOk = $false }

            if (-not $dnsOk) {
                $dnsFailures++
                if ($dnsFailures -ge 2 -and (Get-Date) -ge $script:nextDnsTry) {
                    $script:nextDnsTry = (Get-Date).AddSeconds(30)
                    $dnsFailures = 0
                    $relay = Join-Path $KitRoot 'helpers\dns_relay.py'
                    KLog "dns_relay not answering - restarting"
                    Start-Process -WindowStyle Hidden -FilePath 'python' `
                        -ArgumentList "`"$relay`"", '--ip', $LanIp, '--zones', $Zone,
                                     '--log', "`"$(Join-Path $logDir 'dns_relay.log')`""
                }
            } else { $dnsFailures = 0 }
        }

        # optional TCP pass-through relays (state\relays.json)
        $rf = Join-Path $KitRoot 'state\relays.json'
        if (Test-Path $rf) {
            foreach ($r in (Get-Content $rf -Raw | ConvertFrom-Json)) {
                $port = [int]($r.listen.ToString().Split(':')[-1])
                $relayPorts[$port] = $r
                if (-not (Test-Tcp $port)) {
                    if (-not $relayRetry.ContainsKey($port) -or (Get-Date) -ge $relayRetry[$port]) {
                        $relayRetry[$port] = (Get-Date).AddSeconds(30)
                        Start-Relay $r.listen $r.target
                    }
                }
            }
        }
    } catch {
        KLog ("loop error: " + $_.Exception.Message)
    }
    Start-Sleep -Seconds $IntervalSeconds
}
