# New laptop setup

The kit is portable: clone or copy the repository and run one command. Nothing is installed on the device and the device does **not** need
to be on the same network as the laptop.

Use only on devices and apps you are authorised to test.

---

## Device one-time prep

1. Settings -> About phone/tablet -> tap **Build number** 7x -> Developer options.
2. Developer options -> **USB debugging** ON.
3. Connect USB. On the device tap **Allow** for the new laptop's RSA key.
   (If no prompt: Developer options -> **Revoke USB debugging authorizations**,
   unplug/replug.)

Root (Magisk or another root manager) must already be installed - the kit uses
`su` for the hosts mapping, the CA store and iptables. Check with:

```powershell
adb shell "su -M -c id"
# or: adb shell "su -c id"
# uid=0(root) ...
```

---

## Install on the laptop

| Tool | Why | Check |
|---|---|---|
| **Android platform-tools** (adb) | talks to the device | `adb version` |
| **Python 3.10+** (python.org, "Add to PATH") | quickstart, daemon, relays | `python --version` |
| **Git for Windows** (or OpenSSL) | converts the Burp CA | `openssl version` |
| **Burp Suite** | the capture proxy | running |
| OEM USB driver (if needed) | so `adb devices` sees the device | `adb devices` |

The kit auto-finds adb in PATH, `%LOCALAPPDATA%\Android\Sdk\platform-tools`,
`%ProgramFiles%\Android\platform-tools`, `C:\platform-tools`, or the path in
the `ADB` environment variable; openssl in PATH or `C:\Program Files\Git\usr\bin\openssl.exe`.

---

## Get the kit

```powershell
git clone https://github.com/nohaessam237/flutter-burp-autoroute.git
```

When copying from another laptop instead, do not copy `logs\`, `state\` or `__pycache__` from the old laptop - they
are recreated automatically (a stale `state\hosts` may contain old hostnames).

---

## Burp listeners (GUI - must be done by hand)

Burp -> **Proxy -> Proxy settings -> Add**:

| Port | Used for | Required setting |
|---|---|---|
| **8083** | explicit proxy listener used by the bridge (`CONNECT host:port`) | (normal proxy listener, bound to 127.0.0.1) |
| **8080** | plain listener for redirects (80/443) and SNI/Host traffic | Support invisible proxying |

Bind the plain listener to **All interfaces** (or 127.0.0.1 is enough when
everything comes through adb reverse). Other app ports are handled by the
background bridge listeners automatically - Burp does not need a separate
listener for each of them.

`capture.py` detects both ports, prints a **NOTICE** if Burp is not open, and
the background daemon keeps retrying and adding the app's ports once Burp is up.

---

## Backend reachability (VPN)

If the backends are internal, connect the corporate VPN on the laptop first -
Burp resolves and reaches the internal backends itself. The device only talks
to `127.0.0.1` through `adb reverse`.

Verify the laptop can resolve/reach a backend; if not, add a hosts entry or use
`Capture-Mobile.ps1 -HostIp "name=ip"` (writes the Windows hosts file, needs
admin).

---

## Run

```powershell
cd <path>\flutter-burp-autoroute

python capture.py                 # auto-detect app + Burp CA + start daemon
python capture.py --status        # daemon state / reverses / listeners
python capture.py --stop          # stop the daemon
python capture.py --cleanup       # stop the daemon and restore the device
```

or double-click `capture.cmd`.

Optional flags:

| Flag | Meaning |
|---|---|
| `--serial <id>` | pick the device when several are attached |
| `--package auto` | follow the foreground third-party app (default) |
| `--package com.example.app` | watch a fixed package |
| `--burp-ca <file>` | use a specific Burp CA (PEM/DER) instead of auto-download |
| `--wait-burp 120` | wait up to 120 s for Burp listeners |
| `--wait-ca 120` | wait up to 120 s for the Burp CA |
| `--zone corp.local` | optional DNS suffix mode (legacy DNS relay) |
| `--ttl 1800` | prune unused discovered ports after N seconds |
| `--core-ports 8080` | ports the daemon never prunes |

If you prefer the full 14-step diagnostic script:

```powershell
.\Capture-Mobile.cmd -Mode Check -Echo   # dry run, prints every command
.\Capture-Mobile.cmd                     # check -> fix -> verify
powershell -ExecutionPolicy Bypass -File .\Capture-Mobile.ps1   # if blocked
```

---

## What happens automatically

1. `capture.py` finds adb, the device, root and the foreground app.
2. Detects Burp listeners; prints a notice if Burp is closed.
3. Finds the Burp CA (running Burp `/cert`, `--burp-ca`, or
   `state\burp_ca.der`) and installs it into the system store (and Android 14+
   APEX store), using a bind-mount when `/system` is read-only.
4. Starts `helpers\auto_tunnels.py` hidden in the background.
5. The daemon watches the app's logcat **and** scans the app's sockets
   (`/proc/net/tcp*`) for destination ports/hosts, maps hostnames to
   `127.0.0.1` in the device hosts file, adds `adb reverse`, starts local
   bridge listeners that tunnel through Burp's explicit proxy (8083), and adds
   per-UID iptables redirect/DNAT rules for low ports or non-loopback targets.
6. Unused ports are pruned after the TTL; core ports stay. After reboot/USB
   reconnect the daemon re-creates hosts mounts and reverses.

---

## Confirm capture

1. Open the target app on the device and use it normally.
2. Burp -> **Proxy -> HTTP history** should show the app's requests.
3. Watch the daemon log if something is missing:
   `logs\auto_tunnels.log`

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `adb devices` empty | USB debugging off, charge-only cable, or RSA prompt not accepted |
| `adb: unauthorized` | accept the prompt; or Revoke authorizations and replug |
| `running scripts is disabled` | `powershell -ExecutionPolicy Bypass -File .\Capture-Mobile.ps1` |
| `python` opens the Store | install python.org, or disable App Execution Alias |
| `NOTICE: Burp is not listening` | open Burp and add the listeners from "Burp listeners" |
| `Burp CA certificate not found` | open Burp, or export the CA (DER) to `state\burp_ca.der` (or pass `--burp-ca`) |
| `HandshakeException` / cert error but CA is trusted | app has TLS certificate pinning - needs a pin-patch / Frida / reFlutter bypass (see the README) |
| `Failed host lookup: 'host'` | open the app once (daemon learns the host), or re-run |
| App shows "no internet" | VPN down on the laptop, or the CA is not trusted (re-run `capture.py`) |
| App works, nothing in Burp | check `logs\auto_tunnels.log` for bridge/CONNECT errors |
| Everything works, then stops after reboot | host mounts, reverses and iptables are not persistent; the daemon re-adds them, or run `capture.py` again |
| Device left in a modified state | `python capture.py --cleanup` (add `--remove-ca` to also unmount the CA) |
