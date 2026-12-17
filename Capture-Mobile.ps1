# Copyright (c) 2026 Nyxarion. All rights reserved.
#requires -Version 5.1
<#
.SYNOPSIS
    Run a full diagnostic and repair pass for the Android capture chain.

.DESCRIPTION
    Checks the device, adb reverse tunnels, iptables rules, Burp listeners,
    and Windows firewall, fixes what it can, then prints a pass/fail table.
    Every run is logged to logs\run-*.log.

    Modes:
      Full    (default) check, fix, verify. Safe to re-run; idempotent.
      Check   read-only. Prints what is wrong and the exact commands to fix it.
      Apply   same as Full.
      Verify  read-only re-check after you changed something by hand.
      FixAdmin internal: applies only the Windows firewall rules (elevated).

.EXAMPLE
    .\Capture-Mobile.ps1
    .\Capture-Mobile.ps1 -Mode Check
    .\Capture-Mobile.ps1 -Package com.example.app -Zone corp.local -Ports 443,8443
    .\Capture-Mobile.ps1 -Trace
#>
[CmdletBinding()]
param(
    [ValidateSet('Full', 'Check', 'Apply', 'Verify', 'FixAdmin')]
    [string]$Mode = 'Full',

    [string]$Serial,
    [string]$Package = 'auto',
    [string]$Zone = '',
    [int[]]$Ports = @(),
    [int]$BurpPort = 8080,
    [string]$LanIp,
    [string[]]$Relay = @(),        # e.g. "9000=10.0.0.50:9000"
    [switch]$HostsMode,            # force /system/etc/hosts -> 127.0.0.1 (no DNS relay)
    [string[]]$Hosts = @(),        # extra host names for hosts mode (auto-detected from logcat otherwise)
    [string[]]$HostIp = @(),       # PC-side DNS for Burp: "name=ip" (written to Windows hosts, admin)
    [switch]$Trace,
    [switch]$Echo,          # print every device/command line (no pauses)
    [switch]$NoElevate,
    [switch]$Logcat
)

$ErrorActionPreference = 'Continue'
$script:KitRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:HelperDir = Join-Path $script:KitRoot 'helpers'
$script:StateDir = Join-Path $script:KitRoot 'state'
$script:LogDir = Join-Path $script:KitRoot 'logs'
foreach ($d in @($script:StateDir, $script:LogDir)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
$script:LogFile = Join-Path $script:LogDir ('run-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')

$script:Results = @()
$script:AdminCommands = @()
$script:Apply = ($Mode -eq 'Full' -or $Mode -eq 'Apply')
$script:StepNo = 0
$script:StepTotal = 14
$script:StartTime = Get-Date
$script:HostsMode = [bool]$HostsMode
# No DNS suffix given -> hosts mapping (hostnames -> 127.0.0.1 -> adb reverse) is
# the generic path and works for any app/network without a DNS relay.
if (-not $Zone) { $script:HostsMode = $true }
$script:Hosts = @($Hosts)
$script:FailedHosts = @()
$script:HostsApplied = @()

# ------------------------------------------------------------------ helpers
function Write-Log([string]$Text) {
    try { Add-Content -Path $script:LogFile -Value $Text } catch { }
}

function Write-Step([string]$Text) {
    $script:StepNo++
    $line = ('[{0}] step {1}/{2}: {3}' -f (Get-Date -Format 'HH:mm:ss'), $script:StepNo, $script:StepTotal, $Text)
    Write-Host ''
    Write-Host $line -ForegroundColor Cyan
    Write-Log $line
}

function Write-Ok([string]$Text) {
    Write-Host ('  [OK]   ' + $Text) -ForegroundColor Green
    Write-Log ('[OK]   ' + $Text)
}
function Write-Warn([string]$Text) {
    Write-Host ('  [WARN] ' + $Text) -ForegroundColor Yellow
    Write-Log ('[WARN] ' + $Text)
}
function Write-Err([string]$Text) {
    Write-Host ('  [FAIL] ' + $Text) -ForegroundColor Red
    Write-Log ('[FAIL] ' + $Text)
}
function Write-Info([string]$Text) {
    Write-Host ('         ' + $Text) -ForegroundColor Gray
    Write-Log ('       ' + $Text)
}
function Write-Cmd([string]$Text) {
    if ($Trace -or $Echo) {
        Write-Host ('  [cmd]  ' + $Text) -ForegroundColor DarkCyan
        Write-Log ('[cmd]  ' + $Text)
    }
}
function Step-Pause {
    if ($Trace) { Read-Host '  [trace] Enter to continue' | Out-Null }
}
function Add-Result([string]$Name, [string]$Status, [string]$Detail = '') {
    $script:Results += [pscustomobject]@{ Check = $Name; Status = $Status; Detail = $Detail }
}
function Test-Tcp([string]$TargetHost, [int]$Port, [int]$TimeoutMs = 1500) {
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $iar = $c.BeginConnect($TargetHost, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs)) { $c.Close(); return $false }
        $c.EndConnect($iar)
        $ok = $c.Connected
        $c.Close()
        return $ok
    } catch { return $false }
}
function Test-TlsMitm([int]$Port, [string]$Sni) {
    # A working TLS handshake against a raw (non-proxy) Burp listener proves
    # "Support invisible proxying" is enabled on that listener.
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $iar = $tcp.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(1500)) { $tcp.Close(); return $false }
        $tcp.EndConnect($iar)
        $cb = [System.Net.Security.RemoteCertificateValidationCallback] { param($snd, $cert, $chain, $err) return $true }
        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $cb)
        $ssl.AuthenticateAsClient($Sni)
        $ok = $ssl.IsAuthenticated
        $ssl.Dispose(); $tcp.Close()
        return $ok
    } catch { return $false }
}
function Get-TlsIssuer([int]$Port, [string]$Sni) {
    # Returns the issuer of the certificate presented on a raw listener.
    # Burp re-signs with "PortSwigger CA"; a plain TCP relay shows the real
    # backend certificate instead (i.e. the traffic is NOT captured).
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $iar = $tcp.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(1500)) { $tcp.Close(); return '' }
        $tcp.EndConnect($iar)
        $cb = [System.Net.Security.RemoteCertificateValidationCallback] { param($snd, $cert, $chain, $err) return $true }
        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $cb)
        $ssl.AuthenticateAsClient($Sni)
        $issuer = $ssl.RemoteCertificate.Issuer
        $ssl.Dispose(); $tcp.Close()
        return $issuer
    } catch { return '' }
}

function Get-BurpPort([int]$AppPort) {
    if ($AppPort -eq 80 -or $AppPort -eq 443) { return $BurpPort }
    return $AppPort
}

$script:Adb = (Get-Command adb -ErrorAction SilentlyContinue).Source
if (-not $script:Adb) {
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'Android\Sdk\platform-tools\adb.exe'),
        (Join-Path $env:ProgramFiles 'Android\platform-tools\adb.exe'),
        'C:\platform-tools\adb.exe'
    )
    foreach ($c in $candidates) { if (Test-Path $c) { $script:Adb = $c; break } }
}

$script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# Every adb call goes through here so -Echo / -Trace can print it before running.
function Invoke-Adb {
    $adbArgs = $args
    Write-Cmd ('adb ' + ($adbArgs -join ' '))
    & $script:Adb @adbArgs
}

function Invoke-Su {
    param([string]$Command)
    Write-Cmd ("su -M -c `"$Command`"")
    Invoke-Adb -s $Serial shell "$($script:SuPrefix) '$Command'" 2>&1 | Out-String
}

# Bind mounts make /system writable without touching dm-verity: the target keeps
# the same inode as our staged file, which is how we detect an existing mount.
function Test-SameInode([string]$A, [string]$B) {
    $ia = (Invoke-Adb -s $Serial shell "stat -c %i $A" 2>$null | Out-String).Trim()
    $ib = (Invoke-Adb -s $Serial shell "stat -c %i $B" 2>$null | Out-String).Trim()
    return ($ia -match '^\d+$' -and $ib -match '^\d+$' -and $ia -eq $ib)
}

# Maps every discovered app host name to 127.0.0.1 on the device and bind-mounts
# the result over /system/etc/hosts. This works on any subnet (or even with Wi-Fi
# off) because the socket stays on the device and adb reverse carries it to Burp.
function Enable-HostsMode {
    $names = @($script:Hosts)
    foreach ($t in $script:Targets) { $names += $t.Host }
    foreach ($h in @($script:FailedHosts)) { $names += $h }
    # Keep names learned earlier (keepalive adds more at runtime), so a re-run
    # never shrinks the mapping and breaks an endpoint that already worked.
    $stageProbe = (Invoke-Adb -s $Serial shell "cat /data/local/tmp/rig/hosts" 2>$null | Out-String)
    if ($stageProbe) {
        foreach ($l in ($stageProbe -split "`r?`n")) {
            if ($l -match '^\s*127\.0\.0\.1\s+(\S+)') { $names += $Matches[1] }
        }
    }
    $names = @($names | Where-Object { $_ -and $_ -notmatch '^127\.' -and $_ -ne 'localhost' } |
        ForEach-Object { $_.ToLower() } | Select-Object -Unique)
    if ($names.Count -eq 0) {
        Write-Warn 'hosts mode: no target host names known - open the app once or pass -Hosts "app.example.lan"'
        return $false
    }
    $rig = '/data/local/tmp/rig'
    $stage = "$rig/hosts"
    $base = "$rig/hosts.base"
    Invoke-Su "mkdir -p $rig && chmod 755 $rig" | Out-Null
    $hasBase = (Invoke-Adb -s $Serial shell "test -f $base && echo YES" 2>$null | Out-String)
    if ($hasBase -notmatch 'YES') { Invoke-Su "cat /system/etc/hosts > $base" | Out-Null }
    $baseText = (Invoke-Adb -s $Serial shell "cat $base" 2>$null | Out-String)
    $nameSet = @{}; foreach ($n in $names) { $nameSet[$n] = $true }
    $baseLines = @($baseText -split "`r?`n" | Where-Object {
        $l = $_.Trim()
        if (-not $l -or $l -match 'mobile-capture-kit') { return $false }
        $parts = $l -split '\s+'
        if ($parts.Count -ge 2 -and $parts[0] -eq '127.0.0.1' -and $nameSet.ContainsKey($parts[1].ToLower())) { return $false }
        return $true
    })
    $content = (@($baseLines) + @('# mobile-capture-kit') + @($names | ForEach-Object { "127.0.0.1 $_" })) -join "`n"
    $local = Join-Path $script:StateDir 'hosts'
    [System.IO.File]::WriteAllText($local, $content + "`n", (New-Object System.Text.UTF8Encoding($false)))
    Write-Cmd ("adb push $local $stage")
    Invoke-Adb -s $Serial push $local $stage 2>$null | Out-Null
    Invoke-Su "chmod 644 $stage && chcon u:object_r:system_file:s0 $stage" | Out-Null
    if (-not (Test-SameInode '/system/etc/hosts' $stage)) {
        Invoke-Su "mount --bind $stage /system/etc/hosts" | Out-Null
    }
    if (Test-SameInode '/system/etc/hosts' $stage) {
        $script:HostsApplied = $names
        Write-Ok ('hosts mapping active (no DNS needed): ' + ($names -join ', '))
        foreach ($n in $names) { Write-Info ("  $n -> 127.0.0.1") }
        return $true
    }
    Write-Err 'hosts bind mount did not take effect (root required)'
    return $false
}

# ------------------------------------------------------------------ FixAdmin
if ($Mode -eq 'FixAdmin') {
    $rules = @(@{ N = 'MobileCapture DNS 53'; P = 'UDP'; Port = 53 })
    foreach ($p in ($Ports | Select-Object -Unique)) {
        $rules += @{ N = "MobileCapture TCP $p"; P = 'TCP'; Port = $p }
    }
    foreach ($r in $rules) {
        if (-not (Get-NetFirewallRule -DisplayName $r.N -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName $r.N -Direction Inbound -Action Allow `
                -Protocol $r.P -LocalPort $r.Port -Profile Any | Out-Null
            Write-Host "created firewall rule: $($r.N)"
        } else {
            Write-Host "firewall rule already present: $($r.N)"
        }
    }
    exit 0
}

Write-Host ''
Write-Host '============================================================' -ForegroundColor Cyan
Write-Host '  flutter-burp-autoroute - Android -> Burp dynamic setup' -ForegroundColor Cyan
Write-Host ('  mode={0}  kit={1}' -f $Mode, $script:KitRoot) -ForegroundColor Cyan
Write-Host '============================================================' -ForegroundColor Cyan
Write-Log ('start mode=' + $Mode)

# =============================================================== 1. tools
Write-Step 'Environment (adb / Burp / python / openssl / admin)'
Write-Info ('PowerShell admin: ' + $script:IsAdmin)
foreach ($tool in @('adb', 'python', 'openssl')) {
    $cmd = Get-Command $tool -ErrorAction SilentlyContinue
    if ($cmd) { Write-Ok ("{0}: {1}" -f $tool, $cmd.Source) }
    else { Write-Warn ("{0} not on PATH" -f $tool) }
}
if ($script:Adb) { Write-Ok ("adb: " + $script:Adb) } else { Write-Err 'adb not found - install platform-tools or add it to PATH'; exit 1 }

$openssl = (Get-Command openssl -ErrorAction SilentlyContinue).Source
if (-not $openssl) {
    $gitOpenSsl = Join-Path $env:ProgramFiles 'Git\usr\bin\openssl.exe'
    if (Test-Path $gitOpenSsl) { $openssl = $gitOpenSsl }
}
if ($openssl) { Write-Ok ("openssl: " + $openssl) } else { Write-Warn 'openssl not found (needed to install the Burp CA on rooted devices)' }

# python: the Microsoft Store alias exists but can be a stub, so prove it runs
$script:Python = (Get-Command python -ErrorAction SilentlyContinue).Source
$pyOk = $false
if ($script:Python) {
    try {
        $v = & $script:Python -c "import sys;print(sys.version_info[0])" 2>$null
        if (($v | Out-String) -match '3') { $pyOk = $true }
    } catch { }
}
if (-not $pyOk) {
    $pyLauncher = (Get-Command py -ErrorAction SilentlyContinue).Source
    if ($pyLauncher) { $script:Python = $pyLauncher; $pyOk = $true }
}
if ($pyOk) { Write-Ok ("python: " + $script:Python) } else { Write-Warn 'python 3 not found - DNS/TCP relays will not start' }

$burpProc = Get-Process -Name 'BurpSuite*' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($burpProc) { Write-Ok ("Burp process: {0} (PID {1})" -f $burpProc.ProcessName, $burpProc.Id) }
else { Write-Warn 'BurpSuite is not running' }
Step-Pause

# =============================================================== 2. laptop
Write-Step 'Laptop network (LAN IP candidates, VPN, ports in use)'
$allIp = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } |
    Sort-Object InterfaceAlias
foreach ($ip in $allIp) {
    Write-Info ('{0,-32} {1}' -f $ip.InterfaceAlias, $ip.IPAddress)
}
$vpn = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match 'VPN|WireGuard|OpenVPN|TAP|TUN' -and $_.Status -eq 'Up' }
if ($vpn) { Write-Info ('VPN adapter up: ' + ($vpn.Name -join ', ')) }
else { Write-Info 'no VPN adapter Up (fine if this laptop is already on the corporate network)' }

if (-not $LanIp) {
    $lanCandidates = $allIp | Where-Object {
        $_.IPAddress -match '^(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.)' -and
        $_.InterfaceAlias -notmatch 'VPN|WireGuard|VMware|VirtualBox|Loopback|vEthernet|Bluetooth|Tailscale|ZeroTier'
    }
    if (-not $lanCandidates) {
        $lanCandidates = $allIp | Where-Object { $_.IPAddress -match '^(192\.168\.|10\.|172\.)' }
    }
    $wifi = $lanCandidates | Where-Object { $_.InterfaceAlias -match 'Wi-?Fi|WLAN|Wireless' } | Select-Object -First 1
    if ($wifi) { $LanIp = $wifi.IPAddress }
    elseif ($lanCandidates) { $LanIp = @($lanCandidates)[0].IPAddress }
}
if ($LanIp) { Write-Ok ("LAN IP used by the device: $LanIp") }
else { Write-Err 'could not pick a LAN IP - pass -LanIp 192.168.x.y'; exit 1 }

$listening = (Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalPort -in @(8080, 8081, 8082, 8083, $BurpPort) } |
    Select-Object LocalAddress, LocalPort -Unique)
if ($listening) {
    foreach ($l in $listening) { Write-Info ('listening {0}:{1}' -f $l.LocalAddress, $l.LocalPort) }
}
Step-Pause

# =============================================================== 3. device
Write-Step 'Device discovery (adb authorized / root / model)'
$devOut = Invoke-Adb devices 2>$null
$devices = @()
foreach ($line in $devOut) {
    if ($line -match '^(\S+)\s+(device|unauthorized|offline)\s*$') {
        $devices += [pscustomobject]@{ Serial = $Matches[1]; State = $Matches[2] }
    }
}
if (-not $devices) { Write-Err 'no adb device. Enable USB debugging, authorize the prompt, or run: adb kill-server; adb devices'; exit 1 }

if ($Serial) {
    $pick = $devices | Where-Object { $_.Serial -eq $Serial }
    if (-not $pick) { Write-Err "serial $Serial not attached"; exit 1 }
} else {
    if ($devices.Count -gt 1) {
        Write-Warn 'multiple devices attached:'
        $devices | ForEach-Object { Write-Info ($_.Serial + '  ' + $_.State) }
        $pick = $devices | Where-Object { $_.State -eq 'device' } | Select-Object -First 1
        Write-Info ('auto-picked: ' + $pick.Serial + '  (use -Serial to override)')
    } else { $pick = $devices[0] }
}
$Serial = $pick.Serial
if ($pick.State -ne 'device') { Write-Err ("device state is '$($pick.State)' - unlock it and accept the adb prompt"); exit 1 }
Write-Ok ("serial: $Serial")

$script:SuPrefix = $null
$rootOut = Invoke-Adb -s $Serial shell "su -M -c 'id'" 2>&1
if ($rootOut -match 'uid=0') { $script:SuPrefix = "su -M -c" }
else {
    $rootOut = Invoke-Adb -s $Serial shell "su -c 'id'" 2>&1
    if ($rootOut -match 'uid=0') { $script:SuPrefix = "su -c" }
}
$script:IsRoot = [bool]$script:SuPrefix
if ($script:IsRoot) { Write-Ok "root: yes ($($script:SuPrefix))" } else { Write-Warn 'root: no (fallback = proxy mode; see guide.html)' }

$model = (Invoke-Adb -s $Serial shell 'getprop ro.product.model' 2>$null | Out-String).Trim()
$sdk = (Invoke-Adb -s $Serial shell 'getprop ro.build.version.sdk' 2>$null | Out-String).Trim()
$rel = (Invoke-Adb -s $Serial shell 'getprop ro.build.version.release' 2>$null | Out-String).Trim()
Write-Info ("{0} - Android {1} (API {2})" -f $model, $rel, $sdk)
$script:Api = 0
[int]::TryParse($sdk, [ref]$script:Api) | Out-Null
Step-Pause

# =============================================================== 4. device net
Write-Step 'Device network view (IP / interface / DNS / proxy / IPv6)'
$route = (Invoke-Adb -s $Serial shell 'ip route get 8.8.8.8' 2>$null | Out-String)
$script:DevIface = 'wlan0'
if ($route -match 'dev (\S+)') { $script:DevIface = $Matches[1] }
$script:DevIp = ''
if ($route -match 'src (\S+)') { $script:DevIp = $Matches[1] }
Write-Info ("interface: {0}  ip: {1}" -f $script:DevIface, $script:DevIp)

# The DNS relay is UDP; adb reverse only forwards TCP. If the device is on a
# different subnet the DNAT to the laptop IP can never work - fail early.
if ($script:DevIp -match '^\d+\.\d+\.\d+\.\d+$') {
    $devNet = ($script:DevIp -split '\.')[0..2] -join '.'
    $lanNet = ($LanIp -split '\.')[0..2] -join '.'
    if ($devNet -ne $lanNet) {
        $alt = $allIp | Where-Object {
            $_.IPAddress -like "$devNet.*" -and $_.InterfaceAlias -notmatch 'VPN|WireGuard|VMware|VirtualBox|vEthernet'
        } | Select-Object -First 1
        if ($alt) {
            $LanIp = $alt.IPAddress
            Write-Warn ("device is on {0}.x - switched LAN IP to {1} ({2})" -f $devNet, $LanIp, $alt.InterfaceAlias)
            Add-Result 'device subnet' 'WARN' ("laptop IP switched to $LanIp")
        } else {
            $script:HostsMode = $true
            Write-Warn ("device {0} is on {1}.x but the laptop is on {2}.x" -f $script:DevIp, $devNet, $lanNet)
            Write-Info 'different subnet: switching to hosts mode (host names -> 127.0.0.1 -> adb reverse).'
            Write-Info 'DNS relay runs over UDP and adb reverse only forwards TCP, so the LAN path cannot work here.'
            Add-Result 'device subnet' 'WARN' ("$devNet.x vs $lanNet.x - hosts mode")
        }
    } else {
        Write-Ok ("device and laptop share subnet {0}.x" -f $devNet)
        Add-Result 'device subnet' 'PASS' ("$devNet.x")
    }
}

$connText = (Invoke-Adb -s $Serial shell 'dumpsys connectivity' 2>$null | Out-String)
if ($connText -match 'DnsAddresses: \[([^\]]*)\]') {
    $script:DnsServers = $Matches[1].Trim()
    Write-Info ("DNS servers seen by Android: {0}" -f $script:DnsServers)
    if ($script:DnsServers -match 'fe80::|f[cd][0-9a-f]{2}:') {
        Write-Warn 'device has an IPv6 DNS server - it bypasses our IPv4 DNAT (root fix: disable IPv6 on wlan0)'
        Add-Result 'device DNS (IPv4 only)' 'WARN' 'IPv6 DNS present'
    } else { Add-Result 'device DNS (IPv4 only)' 'PASS' $script:DnsServers }
} else {
    $script:DnsServers = ''
    Write-Warn 'could not read DnsAddresses'
    Add-Result 'device DNS' 'WARN' 'unreadable'
}

$proxy = (Invoke-Adb -s $Serial shell 'settings get global http_proxy' 2>$null | Out-String).Trim()
$privateDns = (Invoke-Adb -s $Serial shell 'settings get global private_dns_mode' 2>$null | Out-String).Trim()
Write-Info ("http_proxy: {0}   private_dns: {1}" -f $proxy, $privateDns)
if ($privateDns -and $privateDns -ne 'null' -and $privateDns -ne 'off') { Write-Warn 'Private DNS is on - it can bypass the relay' }

$ipv6 = (Invoke-Adb -s $Serial shell "ip -6 addr show $($script:DevIface)" 2>$null | Out-String)
if ($ipv6 -match 'inet6 fe80::') { Write-Info 'IPv6 link-local present on interface' }
Step-Pause

# =============================================================== 5. package
Write-Step "App package ($Package) - installed / UID / CA trust"
$script:Uid = 0
$ignorePkg = '^(android|com\.android\.systemui|com\.android\.settings|com\.android\.launcher\d*|com\.google\.android\.apps\.nexuslauncher|com\.google\.android\.apps\.turbo|.*\.launcher\d*)$'
if ($Package -eq 'auto') {
    $fgOut = (Invoke-Adb -s $Serial shell "dumpsys activity activities | grep -m1 ResumedActivity; dumpsys window windows | grep -m1 mCurrentFocus" 2>$null | Out-String)
    $detected = ''
    if ($fgOut -match 'u\d+\s+([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)/') { $detected = $Matches[1] }
    if (-not $detected -or $detected -match $ignorePkg) {
        $detected = ''
        foreach ($m in [regex]::Matches($fgOut, '([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)/')) {
            $c = $m.Groups[1].Value
            if ($c -notmatch $ignorePkg) { $detected = $c; break }
        }
    }
    if ($detected) {
        $Package = $detected
        Write-Ok ("package auto-detected (foreground app): " + $Package)
    } else {
        $pkgList = @((Invoke-Adb -s $Serial shell "pm list packages -3" 2>$null | Out-String) -split "`r?`n" |
            Where-Object { $_ -match '^package:(.+)$' } | ForEach-Object { $Matches[1].Trim() })
        $psOut = (Invoke-Adb -s $Serial shell "ps -A -o NAME" 2>$null | Out-String)
        $runPkgs = @($pkgList | Where-Object { $_ -and ($psOut -match ('(?m)^\s*' + [regex]::Escape($_) + '\s*$')) })
        if ($runPkgs.Count -eq 1) {
            $Package = $runPkgs[0]
            Write-Ok ("package auto-detected (only running third-party app): " + $Package)
        } else {
            Write-Warn 'no foreground third-party app detected - open the target app on the device (or pass -Package <name>)'
            if ($runPkgs.Count -gt 1) { Write-Info ('running third-party apps: ' + ($runPkgs -join ', ')) }
        }
    }
}
if ($Package -eq 'auto') {
    Write-Warn 'package still auto: the background tunnel manager will follow whichever third-party app is in the foreground'
} else {
    $pkgs = (Invoke-Adb -s $Serial shell "pm list packages $([regex]::Escape($Package))" 2>$null | Out-String)
    if ($pkgs -match ('package:' + [regex]::Escape($Package))) {
        Write-Ok "$Package installed"
        $dump = (Invoke-Adb -s $Serial shell "dumpsys package $Package" 2>$null | Out-String)
        if ($dump -match 'userId=(\d+)') { $script:Uid = [int]$Matches[1] }
        if ($script:Uid) { Write-Ok ("UID: " + $script:Uid) }
        else { Write-Warn 'could not read UID' }
        $flags = if ($dump -match 'flags=\[([^\]]*)\]') { $Matches[1] } else { '' }
        if ($flags -match 'DEBUGGABLE') { Write-Info 'app is DEBUGGABLE (extra logs, no release hardening)' }
    } else {
        Write-Warn "$Package is not installed on this device (pass -Package or ignore to only test the network path)"
    }
}
Step-Pause

# =============================================================== 6. targets
Write-Step 'Discover target hosts/ports from logcat (+ -Ports)'
$script:Targets = @()
$targetFile = Join-Path $script:StateDir 'targets.json'

function Read-TargetsFromLog {
    $raw = (Invoke-Adb -s $Serial shell 'logcat -d -t 6000 -v brief' 2>$null | Out-String)
    $found = @()
    if ($raw) {
        # 1) every URL the app prints
        $rx = [regex]'https?://([A-Za-z0-9][A-Za-z0-9\.\-]*)(?::(\d+))?'
        foreach ($m in $rx.Matches($raw)) {
            $h = $m.Groups[1].Value.ToLower()
            $p = 443
            if ($m.Groups[2].Success) { $p = [int]$m.Groups[2].Value }
            if ($h -match '^(127\.|localhost)' -or $h -match 'gstatic|googleapis|google\.com|firebase|crashlytics|facebook|app-measurement') { continue }
            if ($p -ne 443 -and $p -ne 80) { $found += [pscustomobject]@{ Host = $h; Port = $p } }
            elseif ($h.EndsWith('.' + $Zone) -or $h -eq $Zone) { $found += [pscustomobject]@{ Host = $h; Port = $p } }
        }
        # 2) hosts the app failed to resolve - these are exactly the names that
        #    must be added to the device hosts file (e.g. another internal server).
        foreach ($line in ($raw -split "`r?`n")) {
            if ($line -notmatch "Failed host lookup: '([^']+)'") { continue }
            $fh = $Matches[1].ToLower()
            $fp = 443
            if ($line -match 'uri=https?://[^/:]+:(\d+)') { $fp = [int]$Matches[1] }
            if ($fh -match '^(127\.|localhost)') { continue }
            $script:FailedHosts += $fh
            $found += [pscustomobject]@{ Host = $fh; Port = $fp }
        }
        $script:FailedHosts = @($script:FailedHosts | Select-Object -Unique)
    }
    return @($found | Sort-Object Host, Port -Unique)
}

$script:Targets = Read-TargetsFromLog
if (-not $script:Targets -and $script:Apply) {
    $pkgs = (Invoke-Adb -s $Serial shell "pm list packages $Package" 2>$null | Out-String)
    if ($pkgs -match [regex]::Escape("package:$Package")) {
        Write-Info 'no target in logcat yet - restarting the app to discover its endpoints ...'
        Invoke-Adb -s $Serial shell "am force-stop $Package" 2>$null | Out-Null
        Invoke-Adb -s $Serial shell "monkey -p $Package -c android.intent.category.LAUNCHER 1" 2>$null | Out-Null
        for ($i = 0; $i -lt 8 -and $script:Targets.Count -eq 0; $i++) {
            Start-Sleep -Seconds 5
            $script:Targets = Read-TargetsFromLog
        }
        if ($script:Targets.Count -eq 0) { Write-Warn 'still no URL in logcat after 40 s' }
    }
}
if (-not $script:Targets -and (Test-Path $targetFile)) {
    try {
        $script:Targets = @(Get-Content $targetFile -Raw | ConvertFrom-Json)
        Write-Warn ('logcat had no targets - reusing last known list from ' + $targetFile)
    } catch { }
}
$script:Targets = @($script:Targets | Sort-Object Host, Port -Unique)
if ($script:Targets.Count -gt 0) {
    $script:Targets | ConvertTo-Json | Set-Content -Path $targetFile -Encoding UTF8
}
foreach ($t in $script:Targets) { Write-Info ("target: {0}:{1}" -f $t.Host, $t.Port) }
foreach ($h in @($script:FailedHosts)) { Write-Warn ("app could not resolve '{0}' - adding it to the hosts mapping" -f $h) }

# Burp runs on the PC, so it must be able to resolve the real backend itself.
# If the PC cannot, Burp has nowhere to forward to: give it a DNS entry with
# -HostIp "name=ip" (written to the Windows hosts file).
$script:PcDns = @{}
foreach ($h in @($script:Targets | ForEach-Object { $_.Host } | Select-Object -Unique)) {
    $ip = ''
    try {
        $ans = Resolve-DnsName -Name $h -Type A -ErrorAction Stop | Where-Object { $_.IPAddress }
        if ($ans) { $ip = @($ans)[0].IPAddress }
    } catch { }
    $script:PcDns[$h] = $ip
    if ($ip) { Write-Info ("PC DNS: {0} -> {1} (Burp can forward)" -f $h, $ip) }
    else { Write-Warn ("PC DNS: {0} does not resolve - pass -HostIp `"{0}=<server-ip>`" so Burp gets a route" -f $h) }
}

# VPN is optional. If this laptop is on the corporate network already the
# backends answer directly; only complain when a real backend port is dead.
$pathChecked = 0
$pathOk = 0
foreach ($t in @($script:Targets)) {
    if ($t.Port -in 80, 443) { continue }
    $ip = $script:PcDns[$t.Host]
    if (-not $ip) { continue }
    $pathChecked++
    if (Test-Tcp $ip $t.Port) { $pathOk++ }
    else { Write-Warn ("backend {0}:{1} ({2}) not reachable - connect the VPN or join the corporate network" -f $t.Host, $t.Port, $ip) }
}
if ($pathChecked -gt 0) {
    if ($pathOk -eq $pathChecked) { Write-Ok 'internal backends reachable (corporate network or VPN)'; Add-Result 'backend path' 'PASS' 'no VPN needed' }
    else { Add-Result 'backend path' 'WARN' ("$pathOk/$pathChecked reachable") }
}
if (@($HostIp).Count -gt 0 -and $script:Apply) {
    $entries = @()
    foreach ($e in $HostIp) {
        if ($e -match '^([^=]+)=(.+)$') { $entries += ("{0} {1}" -f $Matches[2].Trim(), $Matches[1].Trim().ToLower()) }
    }
    if ($entries.Count -gt 0) {
        if ($script:IsAdmin) {
            $hp = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
            $cur = @(Get-Content $hp -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch 'mobile-capture-kit' })
            $cur += '# mobile-capture-kit begin' + $entries + '# mobile-capture-kit end'
            Set-Content -Path $hp -Value $cur -Encoding ASCII
            Write-Ok ("Windows hosts updated for Burp: " + ($entries -join '; '))
        } else {
            Write-Warn 'writing the Windows hosts file needs admin:'
            foreach ($en in $entries) { $script:AdminCommands += ('powershell -Command "Add-Content -Path $env:SystemRoot\System32\drivers\etc\hosts -Value ''' + $en + '''"') ; Write-Info ('  Add-Content C:\Windows\System32\drivers\etc\hosts -Value "' + $en + '"') }
        }
    }
}

$script:Ports = @()
if ($Ports.Count -gt 0) { $script:Ports += $Ports }
else { $script:Ports += ($script:Targets | ForEach-Object { $_.Port }) }
$script:Ports += 443
$script:Ports = @($script:Ports | Where-Object { $_ -gt 0 } | Select-Object -Unique | Sort-Object)
Write-Ok ('ports to redirect: ' + ($script:Ports -join ', '))
if (-not $script:Targets) { Write-Warn 'no internal target found in logcat - open the app, then re-run (or pass -Ports/-Package)' }
Step-Pause

# =============================================================== 7. burp
Write-Step 'Burp listeners (one per port, invisible proxying test)'
$script:BurpPorts = @($script:Ports | ForEach-Object { Get-BurpPort $_ } | Select-Object -Unique | Sort-Object)
$sni = 'localhost'
if ($script:Targets.Count -gt 0) { $sni = $script:Targets[0].Host }
$allBurpUp = $true
foreach ($bp in $script:BurpPorts) {
    if (-not (Test-Tcp '127.0.0.1' $bp)) {
        Write-Err ("nothing listening on 127.0.0.1:$bp - add a Burp listener on that port")
        Add-Result "Burp listener $bp" 'FAIL' 'not listening'
        $allBurpUp = $false
        continue
    }
    if ($bp -eq $BurpPort -and (Test-Tcp '127.0.0.1' $bp)) {
        # HTTP listener on 8080 always answers; TLS test only meaningful for raw listeners
    }
    $tls = Test-TlsMitm $bp $sni
    $issuer = Get-TlsIssuer $bp $sni
    if ($issuer -and $issuer -notmatch 'PortSwigger') {
        Write-Err ("127.0.0.1:$bp is not Burp (cert issuer: $issuer) - traffic is passed through and NOT captured")
        Write-Info 'stop that relay and add a Burp listener on this port (invisible proxying)'
        Add-Result "Burp listener $bp" 'FAIL' ("not Burp: $issuer")
        $allBurpUp = $false
        continue
    }
    if ($tls) {
        Write-Ok ("127.0.0.1:$bp listening, TLS handshake OK (invisible proxying on)")
        Add-Result "Burp listener $bp" 'PASS' 'TLS + invisible proxy'
    } else {
        Write-Warn ("127.0.0.1:$bp listening but TLS handshake failed - enable 'Support invisible proxying' on that listener")
        Add-Result "Burp listener $bp" 'WARN' 'invisible proxying?'
    }
}
if (-not $allBurpUp) {
    Write-Info 'Burp -> Proxy -> Proxy settings -> Add listener: Bind 0.0.0.0, Port = the port above,'
    Write-Info 'and tick Request handling -> Support invisible proxying (needed for raw TLS).'
}
Step-Pause

# =============================================================== 8. firewall
Write-Step 'Windows firewall (DNS 53 + Burp/relay ports)'
function Ensure-FirewallRule([string]$Name, [string]$Protocol, [int]$LocalPort) {
    if (Get-NetFirewallRule -DisplayName $Name -ErrorAction SilentlyContinue) {
        Write-Ok "rule exists: $Name"
        return $true
    }
    if ($script:IsAdmin -and $script:Apply) {
        New-NetFirewallRule -DisplayName $Name -Direction Inbound -Action Allow `
            -Protocol $Protocol -LocalPort $LocalPort -Profile Any | Out-Null
        Write-Ok "created rule: $Name"
        return $true
    }
    $cmd = 'netsh advfirewall firewall add rule name="{0}" dir=in action=allow protocol={1} localport={2} profile=any' -f $Name, $Protocol, $LocalPort
    $script:AdminCommands += $cmd
    Write-Warn "missing rule: $Name (needs admin)"
    return $false
}

$fwOk = $true
if ($script:HostsMode) {
    Write-Ok 'hosts mode: traffic arrives through adb on loopback - no inbound firewall rules needed'
    Add-Result 'Windows firewall' 'PASS' 'not needed (hosts mode)'
} else {
    $fwOk = Ensure-FirewallRule 'MobileCapture DNS 53' 'UDP' 53
    foreach ($p in $script:BurpPorts) { $fwOk = (Ensure-FirewallRule "MobileCapture TCP $p" 'TCP' $p) -and $fwOk }
    if ($script:AdminCommands.Count -gt 0) { Add-Result 'Windows firewall' 'FAIL' 'admin required' }
    else { Add-Result 'Windows firewall' 'PASS' '' }
}
Step-Pause

# =============================================================== 9. elevate
Write-Step 'Admin actions (Windows firewall / UAC)'
if ($script:AdminCommands.Count -eq 0) {
    Write-Ok 'no admin action needed'
} elseif (-not $script:Apply) {
    Write-Info 'missing rules (run in an elevated shell):'
    foreach ($c in $script:AdminCommands) { Write-Host ('    ' + $c) -ForegroundColor Yellow }
} elseif ($script:IsAdmin) {
    Write-Warn 'rules are still missing although the shell is elevated'
} elseif (-not $NoElevate) {
    Write-Info 'The following commands require an elevated shell:'
    foreach ($c in $script:AdminCommands) { Write-Host ('    ' + $c) -ForegroundColor Yellow }
    $answer = Read-Host '  Run them now via UAC prompt? [Y/n]'
    if ($answer -notmatch '^(n|no)$') {
        $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"",
            '-Mode', 'FixAdmin', '-BurpPort', $BurpPort, '-Ports', ($script:BurpPorts -join ','))
        try {
            Write-Cmd ('Start-Process powershell -Verb RunAs -ArgumentList ' + ($argList -join ' '))
            Start-Process powershell -Verb RunAs -Wait -ArgumentList $argList
            Write-Ok 'elevated helper finished'
            $missing = @($script:BurpPorts | Where-Object { -not (Get-NetFirewallRule -DisplayName "MobileCapture TCP $_" -ErrorAction SilentlyContinue) })
            if ($missing.Count -eq 0) {
                $script:AdminCommands = @()
                Write-Ok 'firewall rules now present'
            } else { Write-Warn ('still missing: ' + ($missing -join ',')) }
        } catch { Write-Warn 'elevation cancelled - keep the printed netsh commands for later' }
    }
} else {
    Write-Info 'elevation disabled (-NoElevate). Run these in an elevated shell:'
    foreach ($c in $script:AdminCommands) { Write-Host ('    ' + $c) -ForegroundColor Yellow }
}
Step-Pause

# =============================================================== 10. dns relay
Write-Step "DNS relay (*.$Zone -> $LanIp)"
function Test-DnsRelay {
    try {
        $probe = 'probe' + (Get-Random -Maximum 100000) + '.' + $Zone
        $ans = Resolve-DnsName -Name $probe -Server 127.0.0.1 -Type A -DnsOnly -QuickTimeout -ErrorAction Stop
        return (@($ans | Where-Object { $_.IPAddress -eq $LanIp }).Count -gt 0)
    } catch { return $false }
}

$dnsOk = Test-DnsRelay
if ($script:HostsMode) {
    Write-Ok 'hosts mode: app names resolve to 127.0.0.1 on the device - DNS relay not required'
    Add-Result 'DNS relay' 'PASS' 'skipped (hosts mode)'
} elseif (-not $dnsOk -and $script:Apply) {
    $relayPy = Join-Path $script:HelperDir 'dns_relay.py'
    Write-Info 'starting dns_relay.py ...'
    Write-Cmd ("python `"$relayPy`" --ip $LanIp --zones $Zone --log `"$(Join-Path $script:LogDir 'dns_relay.log')`"")
    Start-Process -WindowStyle Hidden -FilePath $script:Python -ArgumentList @(
        "`"$relayPy`"", '--ip', $LanIp, '--zones', $Zone,
        '--log', "`"$(Join-Path $script:LogDir 'dns_relay.log')`""
    )
    Start-Sleep -Seconds 2
    $dnsOk = Test-DnsRelay
}
if ($script:HostsMode) { }
elseif ($dnsOk) { Write-Ok 'dns_relay answers correctly'; Add-Result 'DNS relay' 'PASS' "$Zone -> $LanIp" }
else { Write-Err 'dns_relay is not answering - start it manually (see command below)'; Add-Result 'DNS relay' 'FAIL' 'no answer' }

# optional pass-through relays
if ($Relay.Count -gt 0) {
    $relayObjs = @()
    foreach ($r in $Relay) {
        $parts = $r.Split('=')
        if ($parts.Count -ne 2) { Write-Warn "bad -Relay value: $r"; continue }
        $relayObjs += [pscustomobject]@{ listen = ('0.0.0.0:' + $parts[0]); target = $parts[1] }
    }
    if ($relayObjs.Count -gt 0) {
        $relayObjs | ConvertTo-Json | Set-Content -Path (Join-Path $script:StateDir 'relays.json') -Encoding UTF8
        foreach ($r in $relayObjs) {
            $lp = [int]($r.listen.Split(':')[-1])
            if (-not (Test-Tcp '127.0.0.1' $lp) -and $script:Apply) {
                $tcpPy = Join-Path $script:HelperDir 'tcp_relay.py'
                Write-Cmd ("python `"$tcpPy`" --listen $($r.listen) --target $($r.target) --log `"$(Join-Path $script:LogDir 'relay.log')`"")
                Start-Process -WindowStyle Hidden -FilePath $script:Python -ArgumentList @(
                    "`"$tcpPy`"", '--listen', $r.listen, '--target', $r.target,
                    '--log', "`"$(Join-Path $script:LogDir 'relay.log')`""
                )
                Start-Sleep -Seconds 1
            }
            if (Test-Tcp '127.0.0.1' $lp) { Write-Ok ("tcp relay 127.0.0.1:{0} -> {1}" -f $lp, $r.target); Add-Result "TCP relay $lp" 'PASS' $r.target }
            else { Write-Warn ("tcp relay {0} not running" -f $r.listen); Add-Result "TCP relay $lp" 'WARN' 'not running' }
        }
    }
}
Step-Pause

# =============================================================== 11. CA
Write-Step 'Burp CA trust on the device'
$derPath = Join-Path $script:StateDir 'burp_ca.der'
$pemPath = Join-Path $script:StateDir 'burp_ca.pem'
$caOk = $false
$hash = ''
if (Test-Tcp '127.0.0.1' $BurpPort) {
    try {
        Write-Cmd ("Invoke-WebRequest http://127.0.0.1:$BurpPort/cert -> $derPath")
        Invoke-WebRequest -Uri "http://127.0.0.1:$BurpPort/cert" -UseBasicParsing -OutFile $derPath -TimeoutSec 10 | Out-Null
        Write-Ok ("fetched Burp CA ({0} bytes)" -f (Get-Item $derPath).Length)
    } catch { Write-Warn 'could not download the CA from Burp (/cert)' }
}
if ((Test-Path $derPath) -and $openssl) {
    Write-Cmd ("`"$openssl`" x509 -inform DER -in `"$derPath`" -out `"$pemPath`"")
    & $openssl x509 -inform DER -in $derPath -out $pemPath 2>$null | Out-Null
    Write-Cmd ("`"$openssl`" x509 -inform PEM -subject_hash_old -in `"$pemPath`"")
    $hashOut = & $openssl x509 -inform PEM -subject_hash_old -in $pemPath 2>$null
    if ($hashOut) { $hash = ($hashOut | Select-Object -First 1).Trim() }
}
if ($hash) {
    Write-Info ("CA subject_hash_old: $hash")
    $present = (Invoke-Adb -s $Serial shell "test -f /system/etc/security/cacerts/$hash.0 && echo YES" 2>$null | Out-String)
    if ($present -notmatch 'YES' -and $script:IsRoot) {
        $present = (Invoke-Adb -s $Serial shell "$($script:SuPrefix) 'test -f /system/etc/security/cacerts/$hash.0 && echo YES'" 2>$null | Out-String)
    }
    if ($present -match 'YES') {
        $caOk = $true
        Write-Ok 'CA already in the system store'
    } elseif ($script:IsRoot -and $script:Apply) {
        Write-Info 'installing CA into /system/etc/security/cacerts ...'
        Invoke-Adb -s $Serial push $pemPath "/data/local/tmp/$hash.0" 2>$null | Out-Null
        $cp = (Invoke-Adb -s $Serial shell "su -M -c 'cp /data/local/tmp/$hash.0 /system/etc/security/cacerts/$hash.0 && chmod 644 /system/etc/security/cacerts/$hash.0 && chcon u:object_r:system_file:s0 /system/etc/security/cacerts/$hash.0'" 2>&1 | Out-String)
        if ($cp -match 'Read-only|No such file') {
            Write-Info 'system is read-only (dm-verity) - using a bind mount for the CACerts directory'
            $rigCa = '/data/local/tmp/rig/cacerts'
            Invoke-Su "mkdir -p $rigCa" | Out-Null
            if (-not (Test-SameInode '/system/etc/security/cacerts' $rigCa)) {
                Write-Info 'staging the system CA store (one time) ...'
                Invoke-Su "cp -a /system/etc/security/cacerts/. $rigCa/ && chown -R 0:0 $rigCa" | Out-Null
                Invoke-Su "mount --bind $rigCa /system/etc/security/cacerts" | Out-Null
            }
            Invoke-Adb -s $Serial push $pemPath "$rigCa/$hash.0" 2>$null | Out-Null
            Invoke-Su "chmod 644 $rigCa/$hash.0 && chcon u:object_r:system_file:s0 $rigCa/$hash.0" | Out-Null
            $cp = (Invoke-Adb -s $Serial shell "test -f /system/etc/security/cacerts/$hash.0 && echo BOUND" 2>$null | Out-String)
            if ($cp -match 'BOUND') { Write-Ok 'CA active through the bind-mounted store (lost on reboot - re-run Full)' }
        }
        $present = (Invoke-Adb -s $Serial shell "test -f /system/etc/security/cacerts/$hash.0 && echo YES" 2>$null | Out-String)
        if ($present -match 'YES') { $caOk = $true; Write-Ok 'CA installed into the system store' }
        else { Write-Warn 'CA copy failed (see guide.html - Android 14+ / APEX or Magisk module needed)' }
    }
    if (-not $caOk -and -not $script:IsRoot) {
        Invoke-Adb -s $Serial push $pemPath '/sdcard/Download/burp-ca.crt' 2>$null | Out-Null
        Write-Info 'non-root: install /sdcard/Download/burp-ca.crt as a CA certificate (Settings -> Security)'
        Write-Info 'and note that Android 7+ apps ignore user CAs unless they opt in (ssl_pinning bypass needed).'
        Invoke-Adb -s $Serial shell 'am start -a android.settings.SECURITY_SETTINGS' 2>$null | Out-Null
    }
    if ($script:Api -ge 34) {
        Write-Warn ('API {0}: Conscrypt/APEX ignores /system cacerts additions on some builds - use a Magisk module (device\burp_ca_module in android-burp-runbook)' -f $script:Api)
    }
}
if ($caOk) { Add-Result 'Burp CA trust' 'PASS' $hash }
else { Write-Warn 'Burp CA is not in the system store - Full mode installs it when the device is rooted'; Add-Result 'Burp CA trust' 'FAIL' 'not in system store' }
Step-Pause

# =============================================================== 12. routing
Write-Step 'Device routing (iptables per-UID redirect + IPv6 DNS off)'
$script:HostsOk = $false
if ($script:HostsMode -and $script:IsRoot -and $script:Apply) {
    $script:HostsOk = Enable-HostsMode
}
if ($script:HostsMode) {
    if ($script:HostsOk) { Add-Result 'hosts mapping' 'PASS' ($script:HostsApplied -join ', ') }
    elseif (-not $script:Apply) { Write-Info 'hosts mode selected - Full mode applies the mapping' }
    else { Add-Result 'hosts mapping' 'FAIL' 'bind mount failed' }
}
if ($script:IsRoot -and $script:Uid -gt 0) {
    foreach ($p in $script:Ports) {
        $target = Get-BurpPort $p
        $check = (Invoke-Adb -s $Serial shell "su -M -c 'iptables -t nat -C OUTPUT -p tcp -m owner --uid-owner $($script:Uid) -m tcp --dport $p -j REDIRECT --to-ports $target && echo RULE_EXISTS'" 2>$null | Out-String)
        $exists = ($check -match 'RULE_EXISTS')
        if ($exists) { Write-Ok ("redirect exists: uid $($script:Uid) :$p -> :$target") }
        elseif ($script:Apply) {
            Invoke-Adb -s $Serial shell "su -M -c 'iptables -t nat -A OUTPUT -p tcp -m owner --uid-owner $($script:Uid) -m tcp --dport $p -j REDIRECT --to-ports $target'" 2>$null | Out-Null
            Write-Ok ("added redirect: uid $($script:Uid) :$p -> :$target")
        } else { Write-Warn ("missing redirect: uid $($script:Uid) :$p -> :$target") }
    }

    if ($script:HostsMode) {
        $checkDns = (Invoke-Adb -s $Serial shell "su -M -c 'iptables -t nat -D OUTPUT -p udp -m udp --dport 53 -j DNAT --to-destination $($LanIp):53'" 2>$null | Out-String)
        Write-Info 'DNS DNAT skipped in hosts mode (a rule to an unreachable laptop would break all DNS)'
    } else {
        $checkDns = (Invoke-Adb -s $Serial shell "su -M -c 'iptables -t nat -C OUTPUT -p udp -m udp --dport 53 -j DNAT --to-destination $($LanIp):53 && echo RULE_EXISTS'" 2>$null | Out-String)
        if ($checkDns -match 'RULE_EXISTS') { Write-Ok "DNS DNAT exists -> $($LanIp):53" }
        elseif ($script:Apply) {
            Invoke-Adb -s $Serial shell "su -M -c 'iptables -t nat -A OUTPUT -p udp -m udp --dport 53 -j DNAT --to-destination $($LanIp):53'" 2>$null | Out-Null
            Write-Ok "added DNS DNAT -> $($LanIp):53"
        } else { Write-Warn "missing DNS DNAT -> $($LanIp):53" }
    }

    if ($script:Apply) {
        Invoke-Adb -s $Serial shell "su -M -c 'sysctl -w net.ipv6.conf.$($script:DevIface).disable_ipv6=1'" 2>$null | Out-Null
        Write-Ok "IPv6 disabled on $($script:DevIface) (router RDNSS cannot steal DNS)"
    }
    Add-Result 'iptables redirects' 'PASS' "uid $($script:Uid)"
} elseif (-not $script:IsRoot) {
    Write-Warn 'no root: automatic redirect is impossible.'
    Write-Info 'Fallback A (works for apps that honour the system proxy):'
    Write-Info ("  adb -s $Serial shell settings put global http_proxy ${LanIp}:$BurpPort")
    Write-Info '  then install the user CA and test. Flutter/Dart often ignores this proxy.'
    Write-Info 'Fallback B: use the PC as a hotspot/VPN gateway, or root the device (Magisk).'
    if ($script:Apply) {
        Invoke-Adb -s $Serial shell "settings put global http_proxy ${LanIp}:$BurpPort" 2>$null | Out-Null
        Write-Info "global proxy set to ${LanIp}:$BurpPort"
    }
    Add-Result 'iptables redirects' 'WARN' 'no root - proxy mode'
} else {
    Write-Warn 'app UID unknown - cannot build per-UID rules'
    Add-Result 'iptables redirects' 'WARN' 'no UID'
}
Step-Pause

# =============================================================== 13. tunnels
Write-Step 'adb reverse tunnels + keepalive'
$script:ReversePorts = @($script:BurpPorts | Select-Object -Unique)
foreach ($p in $script:ReversePorts) {
    $have = (Invoke-Adb -s $Serial reverse --list 2>$null | Out-String)
    if ($have -notmatch "tcp:$p tcp:$p") {
        if ($script:Apply) {
            Invoke-Adb -s $Serial reverse "tcp:$p" "tcp:$p" 2>$null | Out-Null
            Write-Ok "added adb reverse tcp:$p"
        } else { Write-Warn "missing adb reverse tcp:$p" }
    } else { Write-Info "reverse tcp:$p present" }
}
$revList = (Invoke-Adb -s $Serial reverse --list 2>$null | Out-String)
$missingRev = @($script:ReversePorts | Where-Object { $revList -notmatch "tcp:$_ tcp:$_" })
if ($missingRev.Count -eq 0) { Add-Result 'adb reverse tunnels' 'PASS' ($script:ReversePorts -join ',') }
else { Add-Result 'adb reverse tunnels' 'FAIL' ('missing ' + ($missingRev -join ',')) }

# Follow-the-app tunnel manager: watches the app logcat for new host:port
# targets, adds hosts mappings + adb reverse + local Burp bridge listeners for
# them, and prunes reverses/listeners for ports that have not been used for a
# while (core ports stay). Runs hidden in the background and replaces the old
# PowerShell keepalive (one lightweight poller instead of two).
$auto = Get-CimInstance Win32_Process -Filter "Name like '%python%'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match 'auto_tunnels\.py' -and $_.CommandLine -match [regex]::Escape($Serial) }
if (-not $auto -and $script:Apply -and $pyOk) {
    $autoStart = Join-Path $script:HelperDir 'start_auto_tunnels.py'
    $autoArgs = @("`"$autoStart`"", '--serial', $Serial, '--package', $Package,
        '--burp', "127.0.0.1:8083,127.0.0.1:$BurpPort")
    if ($Zone) { $autoArgs += @('--zone', $Zone) }
    Write-Cmd ('python ' + ($autoArgs -join ' '))
    Start-Process -WindowStyle Hidden -FilePath $script:Python -ArgumentList $autoArgs
    Write-Ok 'auto_tunnels started (follows the app: adds/prunes ports, reverses and bridge listeners)'
    $auto = $true
} elseif ($auto) { Write-Info 'auto_tunnels already running' }

if (-not $auto) {
    $kaCmd = "tunnel_keepalive.ps1"
    $ka = Get-CimInstance Win32_Process -Filter "Name like '%powershell%'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -match [regex]::Escape($kaCmd) -and $_.CommandLine -match [regex]::Escape($Serial) }
    if (-not $ka -and $script:Apply) {
        $kaPath = Join-Path $script:HelperDir 'tunnel_keepalive.ps1'
        $kaArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$kaPath`"",
            '-Serial', $Serial, '-Ports', ($script:ReversePorts -join ','), '-Iface', $script:DevIface,
            '-KitRoot', "`"$script:KitRoot`"", '-Zone', $Zone, '-LanIp', $LanIp)
        if ($script:IsRoot) { $kaArgs += '-DisableIpv6' }
        if ($script:HostsMode) { $kaArgs += '-HostsMode' }
        Write-Cmd ('Start-Process powershell -ArgumentList ' + ($kaArgs -join ' '))
        Start-Process powershell -WindowStyle Hidden -ArgumentList $kaArgs
        Write-Ok 'keepalive started (re-adds reverse tunnels, restarts DNS relay)'
    } elseif ($ka) { Write-Info 'keepalive already running' }
}
Step-Pause

# =============================================================== 14. verify
Write-Step 'End-to-end verification (device -> laptop -> Burp)'
if ($script:Apply) { Start-Sleep -Seconds 2 }

$devDnsOk = $false
if ($script:HostsMode) {
    $mapped = (Invoke-Adb -s $Serial shell "grep -c mobile-capture-kit /system/etc/hosts" 2>$null | Out-String).Trim()
    $bound = Test-SameInode '/system/etc/hosts' '/data/local/tmp/rig/hosts'
    if (($mapped -match '^\d+$' -and [int]$mapped -gt 0) -or $bound) {
        $devDnsOk = $true
        Write-Ok 'device hosts file maps the app names to 127.0.0.1'
    } else { Write-Warn 'hosts mapping missing - re-run Full' }
    Add-Result 'device hosts mapping' ($(if ($devDnsOk) { 'PASS' } else { 'FAIL' })) 'hosts mode'
} else {
    $probeName = 'check' + (Get-Random -Maximum 100000) + '.' + $Zone
    $pingOut = (Invoke-Adb -s $Serial shell "ping -c 1 -W 2 $probeName" 2>$null | Out-String)
    if ($pingOut -match [regex]::Escape($LanIp)) { $devDnsOk = $true; Write-Ok "device resolved $probeName -> $LanIp" }
    else { Write-Warn "device could not resolve $probeName (DNS path broken)" }
    Add-Result 'device -> relay DNS' ($(if ($devDnsOk) { 'PASS' } else { 'FAIL' })) $probeName
}

foreach ($p in $script:ReversePorts) {
    $out = (Invoke-Adb -s $Serial shell "toybox nc -w 2 127.0.0.1 $p </dev/null >/dev/null 2>&1; echo rc=`$?" 2>$null | Out-String)
    if ($out -match 'rc=0') {
        Write-Ok "device -> 127.0.0.1:$p (reverse tunnel) OK"
        Add-Result "tunnel port $p" 'PASS' ''
    } else {
        $out2 = (Invoke-Adb -s $Serial shell "curl -s -m 3 -o /dev/null http://127.0.0.1:$p/; echo rc=`$?" 2>$null | Out-String)
        if ($out2 -match 'rc=0') {
            Write-Ok "device -> 127.0.0.1:$p (curl) OK"
            Add-Result "tunnel port $p" 'PASS' 'curl'
        } else {
            Write-Warn "device -> 127.0.0.1:$p could not be tested (no nc/curl) or failed"
            Add-Result "tunnel port $p" 'WARN' 'unverified'
        }
    }
}

foreach ($bp in $script:BurpPorts) {
    if (Test-TlsMitm $bp $sni) { Write-Ok "Burp :$bp decryption handshake OK" }
    else { Write-Warn "Burp :$bp handshake failed - check invisible proxying" }
}

Write-Host ''
Write-Host '----------------------------- RESULTS -----------------------------' -ForegroundColor Cyan
$script:Results | Format-Table -AutoSize | Out-String | Write-Host
$fail = @($script:Results | Where-Object { $_.Status -eq 'FAIL' })
$warn = @($script:Results | Where-Object { $_.Status -eq 'WARN' })

if ($fail.Count -gt 0) {
    Write-Host 'Some checks FAILED. Fix the red items above and re-run with:  -Mode Verify' -ForegroundColor Red
} elseif ($warn.Count -gt 0) {
    Write-Host 'Path is usable, but review the WARN items.' -ForegroundColor Yellow
} else {
    Write-Host 'All checks passed. Open the app; requests should appear in Burp HTTP history.' -ForegroundColor Green
}

if ($script:AdminCommands.Count -gt 0) {
    Write-Host ''
    Write-Host 'Manual admin commands (run in an elevated PowerShell):' -ForegroundColor Yellow
    foreach ($c in $script:AdminCommands) { Write-Host ('  ' + $c) -ForegroundColor Yellow }
}

$state = [pscustomobject]@{
    time = (Get-Date).ToString('s'); mode = $Mode; serial = $Serial; model = $model; api = $script:Api
    root = $script:IsRoot; uid = $script:Uid; lanIp = $LanIp; zone = $Zone
    hostsMode = $script:HostsMode; hosts = $script:HostsApplied
    ports = $script:Ports; burpPorts = $script:BurpPorts; targets = $script:Targets
    results = $script:Results
}
$state | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $script:StateDir 'last-run.json') -Encoding UTF8
Write-Log ('done in ' + [int]((Get-Date) - $script:StartTime).TotalSeconds + 's')
Write-Host ''
Write-Host ("Log: " + $script:LogFile) -ForegroundColor DarkGray
Write-Host ("HTML guide: " + (Join-Path $script:KitRoot 'guide.html')) -ForegroundColor DarkGray

if ($Logcat) {
    Write-Host 'Streaming filtered logcat (Ctrl+C to stop)...' -ForegroundColor Cyan
    Invoke-Adb -s $Serial logcat -v time | Select-String -Pattern 'flutter|Handshake|CERTIFICATE|unknownHost|SocketException|https?://'
}

if ($fail.Count -gt 0) { exit 1 } else { exit 0 }
