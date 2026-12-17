# flutter-burp-autoroute

Capture Flutter and native Android app traffic in Burp Suite on rooted devices, without proxy settings or APK patching.

Use only on devices and apps you are authorised to test. The kit changes the device's network state as root (hosts file, iptables, CA store). Run `python capture.py --cleanup` when you are done.

## Why

Getting a Flutter app's traffic into Burp usually fails for three separate reasons:

| Problem | Cause | What the kit does |
|---|---|---|
| The app ignores the proxy | Flutter's `dart:io` does not use the Android proxy setting | Redirects the app's connections with `adb reverse`, a hosts entry and per-UID iptables rules |
| The app does not trust Burp | Apps targeting API 24+ ignore user-installed CAs | Installs the Burp CA into the system store (and the Conscrypt APEX store on Android 14+) |
| Internal hostnames do not resolve on the device | The backend is only reachable from the laptop's VPN | Maps hostnames to `127.0.0.1` on the device; Burp on the laptop resolves and reaches the real backend |

The device never needs the VPN and does not have to be on the same network as the laptop.

## How it works

```
app -> hosts entry (127.0.0.1) -> adb reverse -> local bridge listener
    -> Burp explicit proxy (CONNECT host:port) -> Burp MITM -> backend
```

- High ports: `adb reverse tcp:P` plus a bridge listener on `127.0.0.1:P` that sends the connection through Burp with `CONNECT host:P`.
- Low ports (80, 443, anything below 1024): `adb reverse` cannot bind them on the device, so a per-UID iptables `REDIRECT` sends them to Burp's invisible listener on 8080.
- Apps that connect to an IP and log nothing: the daemon reads `/proc/net/tcp*` for the app UID and adds a per-UID `DNAT` to `127.0.0.1:P`. The real hostname comes from the TLS SNI or HTTP `Host` header.

A background daemon follows the foreground app, discovers new hosts and ports from logcat and socket scans, adds what is needed, prunes what is no longer used, and repairs everything after a reboot or USB reconnect.

## Requirements

Laptop:
- Windows 10/11
- Python 3.10+ (standard library only, nothing to `pip install`)
- Android platform-tools (`adb`)
- OpenSSL (Git for Windows ships one)
- Burp Suite

Device:
- Rooted (Magisk recommended), `su` working from `adb shell`
- USB debugging enabled and authorised

## Compatibility

| Item | Status |
|---|---|
| Windows 10/11 host | Tested |
| Linux / macOS host | Untested. The Python code is mostly portable; the PowerShell scripts are Windows-only |
| Android 10 (API 29), rooted | Tested |
| Android 11-13 | Untested |
| Android 14+ (Conscrypt APEX CA store) | Experimental. The CA bind into the APEX store may not reach every app mount namespace |

## Burp setup

Add two listeners under Proxy > Proxy settings > Proxy listeners:

| Listener | Purpose | Setting |
|---|---|---|
| `127.0.0.1:8083` | explicit proxy used by the bridge for `CONNECT` | normal listener |
| `127.0.0.1:8080` | redirected low-port traffic | Request handling > Support invisible proxying |

Burp has no API for creating listeners, so this is a one-time manual step. `capture.py` checks for both and keeps retrying if Burp is not up yet.

The kit downloads the Burp CA from `http://127.0.0.1:8080/cert` when Burp is running. Otherwise export it from Proxy settings > Import/export CA certificate > Certificate in DER format, and save it as `state\burp_ca.der` or pass `--burp-ca <file>`.

## Quick start

```powershell
git clone https://github.com/nohaessam237/flutter-burp-autoroute.git
cd flutter-burp-autoroute
python capture.py
```

Or double-click `capture.cmd`. It finds adb and the device, checks root, picks the app in the foreground (or shows a list of installed apps to choose from, where Enter means follow whatever app you open), checks the Burp listeners, installs the Burp CA and starts the daemon in the background. Open the app and use it; requests show up in Burp's HTTP history.

```powershell
python capture.py --status                 # daemon state, reverses, listeners
python capture.py --stop                   # stop the daemon only
python capture.py --cleanup                # stop the daemon and restore the device
python capture.py --cleanup --remove-ca    # also unmount the Burp CA
python capture.py --package com.example.app --burp-ca D:\certs\burp.der
python capture.py --serial <id>            # pick a device when several are attached
```

| Option | Meaning |
|---|---|
| `--serial <id>` | adb serial (default: first attached device) |
| `--package auto\|<pkg>` | follow the foreground app (default) or pin one package |
| `--burp <list>` | Burp candidates, explicit proxy first (default `127.0.0.1:8083,127.0.0.1:8080`) |
| `--burp-ca <file>` | Burp CA in PEM or DER |
| `--zone <suffix>` | optional DNS suffix mode (uses `helpers\dns_relay.py`) |
| `--core-ports <list>` | ports the daemon never prunes (default `8080`) |
| `--ttl <sec>` | prune a discovered port after this long unused (default 1800) |
| `--interval <sec>` | daemon poll interval (default 10) |
| `--wait-burp <sec>` / `--wait-ca <sec>` | wait for Burp or the CA before giving up |
| `--no-ca` | skip CA detection and install |
| `--no-prompt` | never ask which app to capture (for scripts) |
| `--no-daemon` | prepare only |
| `--foreground` | run the daemon in this console |

## Cleanup

Run this when you finish testing. It puts the device back the way it was, with nothing to undo by hand.

```powershell
python capture.py --cleanup
python capture.py --cleanup --remove-ca                   # also unmount the Burp CA
python capture.py --cleanup --package com.example.app     # no state from a previous run
```

| What | Removed |
|---|---|
| Background daemon and bridge listeners | yes |
| `adb reverse` tunnels created by the kit | yes |
| nat `REDIRECT` / `DNAT` rules for the app UID | yes |
| Device-wide DNS redirect (`udp/53 DNAT` from DNS mode) | yes |
| IPv6 disabled on `wlan0` by DNS mode | re-enabled |
| Hosts file bind mount | yes |
| Burp CA bind mounts | only with `--remove-ca` |

It prints a table with the result of each item and exits 1 if anything failed. Running it twice is safe; the second run reports `nothing to clean`.

Things to know:

- The UID sweep removes every nat `REDIRECT` rule (and `DNAT` to `127.0.0.1`) for the app UID, including rules you added by hand with `device/setup_redirect.sh`.
- If the app was reinstalled since the last run, rules for both the old and the new UID are removed.
- Without saved state (`state\auto_tunnels.json`), pass `--package` so the kit can find the UID, and all `adb reverse` tunnels on the device are removed after a warning.
- The DNS redirect is device-wide: while it is in place every app on the device resolves names through the laptop. If the laptop relay stops or the laptop IP changes, the whole device loses DNS. Always run `--cleanup` after using DNS mode.
- The DNS relay process on the laptop (`start_dns.cmd`) is not stopped. It has no effect on the device once the redirect is removed; close it or leave it.

## Daemon details

`helpers\auto_tunnels.py` runs hidden in the background once `capture.py` starts it.

- Follows the foreground third-party app with `--package auto` and re-reads its UID when it changes.
- Discovers hosts and ports from the app's logcat (URLs, `uri=https://host:port/...`, `Failed host lookup`) and from `/proc/net/tcp` and `/proc/net/tcp6`.
- Writes discovered hostnames to the device hosts file as `127.0.0.1 <name>` through a bind mount.
- Adds `adb reverse` and a bridge listener per active high port, and an iptables redirect per low port.
- Prunes ports not seen for `--ttl` seconds; `--core-ports` are always kept.
- Re-checks the Burp CA every 60 seconds while it is missing.

A Dart `SocketException` like `port = 42123` shows the local ephemeral port. The destination port is the one in the `uri=` part of the same line.

Manual control:

```powershell
python helpers\start_auto_tunnels.py --serial <id>     # start hidden
python helpers\start_auto_tunnels.py --status
python helpers\start_auto_tunnels.py --stop
python helpers\auto_tunnels.py --serial <id> --once    # one verbose cycle
```

State lives in `state\` and logs in `logs\`. Both are local and ignored by git.

## Certificate pinning

Installing the Burp CA makes Android trust Burp. Pinning is a separate check inside the app: it compares the server certificate or its public-key hash with a value built into the app and drops the connection when Burp's certificate does not match, even though Android trusts it.

The kit does not bypass pinning. It sets up the network path and the CA. If an app fails with `HandshakeException` or certificate errors while the CA is trusted, pinning or another integrity check is the next thing to look at (Frida, reFlutter for debug builds, or a re-signed build with the pin replaced).

## Per-session setup with a config file

`daily_setup.ps1` re-applies the pieces that decay between sessions for one known app: per-UID iptables rules, `adb reverse` tunnels, an optional DNS relay, optional TCP relays, and a smoke test per port.

```powershell
copy config.example.json config.json       # then edit it
powershell -ExecutionPolicy Bypass -File daily_setup.ps1
powershell -ExecutionPolicy Bypass -File daily_setup.ps1 -Config D:\engagements\app1.json
```

`config.json` is ignored by git. Relative `-Config` paths are resolved from the script folder.

When `dns.enabled` is true the script adds a device-wide DNS redirect. Run `python capture.py --cleanup --package <package>` when you are done.

| Key | Meaning |
|---|---|
| `serial` | adb serial; empty picks the single attached device |
| `package` | target package |
| `ports` | ports the app talks to; 443 is redirected to `low_port_target` |
| `low_port_target` | Burp invisible listener port (8080) |
| `lan_ip` | laptop LAN IP, or `auto` |
| `dns.enabled`, `dns.zone`, `dns.probe_host`, `dns.upstreams` | optional DNS relay for an internal zone |
| `relays` | optional plain TCP relays, `{ "listen": 9000, "target": "host:port" }` |
| `disable_ipv6_on_device` | disable IPv6 on wlan0 so the IPv4-only DNS redirect is used (`--cleanup` re-enables it) |

## Full diagnostic script

`Capture-Mobile.ps1` runs a 14-step check, fix and verify pass and prints a PASS/FAIL table. It is optional; `capture.py` covers the daily flow.

```powershell
.\Capture-Mobile.ps1                   # check, fix, verify
.\Capture-Mobile.ps1 -Mode Check       # read-only report
.\Capture-Mobile.ps1 -Mode Verify      # re-check after a manual fix
.\Capture-Mobile.ps1 -Trace            # pause and print every command
```

Other flags: `-Serial`, `-Package`, `-Zone`, `-Ports`, `-BurpPort`, `-LanIp`, `-HostsMode`, `-Hosts`, `-HostIp`, `-Relay`, `-Echo`, `-NoElevate`, `-Logcat`.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `NOTICE: Burp is not listening` | Burp closed or listeners missing | Open Burp and add the two listeners |
| `Burp CA certificate not found` | Burp closed and no saved CA | Open Burp, or save the DER CA as `state\burp_ca.der` |
| `CERTIFICATE_VERIFY_FAILED` | CA not in the system store | Re-run `capture.py`; on Android 14+ check `/apex/com.android.conscrypt/cacerts` |
| `HandshakeException` with the CA trusted | Certificate pinning | See "Certificate pinning" |
| `Failed host lookup` | Host not discovered yet | Open the app screen again; the daemon adds it |
| App works, Burp shows nothing | Invisible proxying off, or traffic is QUIC | Enable invisible proxying; block UDP 443 for the app (`BLOCK_QUIC=1 device/setup_redirect.sh`) |
| Works, then stops after reinstall | App UID changed | The daemon re-reads it; for manual rules re-run `setup_redirect.sh` |
| Works, then stops after reboot | Mounts, reverses and iptables are not persistent | The daemon re-applies them when the device reconnects |
| Every app on the device says "no internet" after testing | DNS redirect left behind by DNS mode | `python capture.py --cleanup` |

More detail is in `docs/manual-runbook.md`.

## Documentation

- `docs/manual-runbook.md`: each step done by hand, for debugging or devices where the automation does not fit
- `docs/new-laptop.md`: laptop setup checklist
- `docs/guide.html`: visual guide

## Files

| Path | Purpose |
|---|---|
| `capture.py`, `capture.cmd` | one-command start: checks, CA install, daemon |
| `helpers/auto_tunnels.py` | follow-the-app daemon and cleanup |
| `helpers/start_auto_tunnels.py` | start, status, stop, cleanup launcher |
| `helpers/burp_ca.py` | Burp CA fetch, convert and install |
| `helpers/dns_relay.py` | optional UDP/53 relay for an internal zone |
| `helpers/tcp_relay.py` | optional plain TCP relay |
| `helpers/tunnel_keepalive.ps1` | older PowerShell keepalive, used as a fallback |
| `daily_setup.ps1`, `config.example.json` | config-driven per-session setup |
| `start_dns.cmd`, `start_relay.cmd` | launchers for the two relays |
| `Capture-Mobile.ps1`, `Capture-Mobile.cmd` | full diagnostic and setup script |
| `device/` | manual device scripts and a Magisk CA module |
| `docs/` | runbook, laptop setup, visual guide |

## Copyright

Copyright (c) 2026 Nyxarion. All rights reserved.
