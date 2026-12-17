# flutter-burp-autoroute

Route Flutter and native Android app traffic into Burp Suite on a rooted device. No proxy settings, no APK patching.

> For authorised testing only. The tool changes the device's network settings as root; run `--cleanup` when you finish.

## How it works

Flutter apps ignore the Android proxy, so the tool redirects the app's connections instead:

```
app -> hosts / iptables (per app UID) -> adb reverse -> Burp on the laptop -> backend
```

It installs the Burp CA in the system store, follows the app you open, adds tunnels for every new host and port, and repairs them after a reboot or USB reconnect. The device never needs the laptop's VPN.

## Requirements

- Windows 10/11, Python 3.10+ (no packages to install), `adb`, Burp Suite
- Rooted Android device (Magisk) with USB debugging on
- Tested on Android 10. Android 14+ is experimental.

## Burp setup (once)

Proxy > Proxy settings > Proxy listeners > Add:

| Listener | Setting |
|---|---|
| `127.0.0.1:8083` | default |
| `127.0.0.1:8080` | Request handling > **Support invisible proxying** |

Invisible proxying must be on. Without it the app shows a network error and nothing appears in HTTP history. `capture.py` checks this and warns you.

## Usage

```powershell
git clone https://github.com/nohaessam237/flutter-burp-autoroute.git
cd flutter-burp-autoroute
python capture.py
```

With no arguments it opens a menu:

```
  1  start       capture traffic from whatever app you open on the device
  2  app         pick one installed app and capture only that app
  3  status      show the daemon, tunnels and redirect rules
  4  stop        stop the background daemon, keep the device setup
  5  cleanup     stop everything and restore the device
  6  cleanup-ca  same as cleanup, and also remove the Burp CA
  0  exit
```

Type a number or a name; Enter alone picks `start`. The tool walks through six checks. If something in Burp is missing it tells you what to change and waits for you. At the end it shows a live view of what it picks up while you use the app: hosts found, tunnels made, a green `session ... established` line when traffic reaches Burp, and a red `error` line when a backend cannot be reached. Ctrl+C leaves the view; capture keeps running.

The same actions as flags, for scripts:

```powershell
python capture.py --package com.example.app   # capture one app
python capture.py --status                    # what is running
python capture.py --cleanup                   # restore the device when done
```

## Limitations

- It does not bypass certificate pinning. A `HandshakeException` while the CA is installed usually means pinning; use Frida or reFlutter.
- Burp listeners have to be created by hand.

## Troubleshooting

| Problem | Fix |
|---|---|
| App shows a network error, HTTP history is empty | Turn on invisible proxying on the 8080 listener |
| `HandshakeException` / certificate error | Certificate pinning, see Limitations |
| Every app on the device says "no internet" | `python capture.py --cleanup` |
| Stops working after a reinstall or reboot | Nothing to do; the daemon re-applies its rules |

## More

- [docs/advanced.md](docs/advanced.md): all options, cleanup details, daemon, config-file setup, diagnostic script
- [docs/manual-runbook.md](docs/manual-runbook.md): every step done by hand
- [docs/new-laptop.md](docs/new-laptop.md): laptop setup checklist

Copyright (c) 2026 Nyxarion. All rights reserved.
