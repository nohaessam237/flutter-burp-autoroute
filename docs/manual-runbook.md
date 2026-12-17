# Manual runbook: Android to Burp Suite

Manual procedure for routing a **single app's** traffic through Burp Suite on a
**rooted** Android device (phone or tablet), where the target backend is **only
reachable from the PC's VPN**.

Use only on devices and apps you are authorised to test. The automated kit
(`capture.py`, see the README) does all of this for you; this document explains
the individual steps for when you need to do them by hand or debug them.

---

## Overview

```text
tablet app  ──▶  Burp (on PC)  ──▶  PC's VPN  ──▶  internal backend
```

Three things must be true, and each is a separate problem:

| # | Requirement | Why it fails by default |
|---|---|---|
| 1 | App **trusts** Burp's CA | Apps targeting API 24+ ignore user-installed CAs |
| 2 | App's traffic **reaches** Burp | Flutter's `dart:io` ignores the Android Wi-Fi proxy |
| 3 | App can **resolve** the target hostname | Internal DNS is not reachable from the test device |

Root solves 1 and 2. The PC's VPN solves 3 on the *egress* side - the device
never needs the VPN.

---

## Architecture

```text
┌─────────────────────────────┐
│ APP (uid 10xxx)             │
│  connects to target:8443    │
└──────────┬──────────────────┘
           │  PATH A: iptables REDIRECT → 127.0.0.1:8443
           │  PATH B: plain LAN connection → PC_IP:8443
           ▼
┌─────────────────────────────┐
│ adb reverse tcp:8443        │  (PATH A only)
└──────────┬──────────────────┘
           ▼
┌─────────────────────────────┐
│ BURP listener :8443         │  invisible proxying ON
│  terminates TLS, re-originates
└──────────┬──────────────────┘
           ▼
┌─────────────────────────────┐
│ PC VPN (AnyConnect etc.)    │
└──────────┬──────────────────┘
           ▼
      internal backend
```

Burp resolves the backend hostname itself. The *device* only
needs to resolve the name far enough to land on Burp. That is why the device
never needs the corporate VPN, and why a hosts entry pointing at the PC is
sufficient even when the real DNS is internal-only.

---

## Variables

Set these once and reuse them throughout.

| Variable | Meaning | Example |
|---|---|---|
| `PKG` | Target package | `com.example.app` |
| `PORT` | Port(s) the app talks to | `443`, `8443` |
| `PC_IP` | PC's LAN IP | `192.168.x.y` |
| `HOST` | Target hostname | `api.example.lan` |
| `CA_DER` | Burp CA in DER | `burp.der` |

---

## Prerequisites

- Rooted device (Magisk recommended), USB debugging enabled
- `adb` on the PC, device authorised (`adb devices` shows `device`)
- Burp Suite running on the PC
- PC on the VPN that reaches the backend
- Target app installed on the device

```powershell
adb devices
adb shell su -c 'id'                 # must print uid=0
adb shell getprop ro.build.version.sdk
adb shell getprop ro.product.cpu.abi
```

---

## Step 1: recon the device and app

```powershell
# UID (changes on every reinstall - always re-read it)
adb shell dumpsys package <PKG> | Select-String 'userId='

# Which ports does the app actually use? Watch it boot:
adb logcat -c
adb shell am force-stop <PKG>
adb shell am start -n <PKG>/.MainActivity
adb logcat -d | Select-String 'I flutter' | Select-String 'https://'
```

> Flutter apps typically print their base URL via `print`/`debugPrint`, which
> lands in logcat as `I flutter`. That gives you the host and port for free.

---

## Step 2: make the app trust the Burp CA

### Compute the Android cert filename

Android requires `<subject_hash_old>.0`.

```powershell
$ossl = "C:\Program Files\Git\usr\bin\openssl.exe"   # or WSL / Termux
& $ossl x509 -inform DER -in burp.der -out burp.pem
$hash = & $ossl x509 -inform PEM -in burp.pem -subject_hash_old -noout
"$hash.0"
```

### Verify it is really the live Burp CA

The CA in `burp.der` must match the one Burp is currently serving, or every
request will fail.

```powershell
Get-FileHash burp.der -Algorithm SHA256
```

Compare against Burp's `Proxy → Options → Import/Export CA certificate`.

### Install (rooted) - pick ONE

**Option A: persistent Magisk module** (survives reboot) - recommended.

```text
/data/adb/modules/burp_ca_system/
├── module.prop
├── post-fs-data.sh
└── system/etc/security/cacerts/<hash>.0
```

Skeleton files are in `device/burp_ca_module/`. Copy them, drop your `<hash>.0`
in place, `chmod 644`, reboot.

**Option B: one-shot bind mount** (no reboot, lost on reboot).

```powershell
adb push burp.der.pem /data/local/tmp/<hash>.0
adb push device/install_ca_once.sh /data/local/tmp/
adb shell su -M -c 'sh /data/local/tmp/install_ca_once.sh /data/local/tmp/<hash>.0'
```

**Android 14+ (API 34+) caveat:** system CAs moved into the Conscrypt APEX at
`/apex/com.android.conscrypt/cacerts`. Magisk's magic mount does not cover that
path, so `post-fs-data.sh` must bind each cert into the APEX directory as well
(it does). If trust still fails on API 34+, verify with:

```powershell
adb shell su -c 'ls -l /apex/com.android.conscrypt/cacerts | tail'
```

### Verify

```powershell
adb shell su -c 'ls /system/etc/security/cacerts | wc -l'   # count increased
adb shell su -c 'openssl x509 -in /system/etc/security/cacerts/<hash>.0 -noout -subject'  # may be absent on device
```

Then launch the app and watch for handshake errors:

```powershell
adb logcat -c; adb shell am force-stop <PKG>; adb shell am start -n <PKG>/.MainActivity
adb logcat -d | Select-String 'HandshakeException|CERTIFICATE_VERIFY_FAILED'
```

No output = trust works.

### Unrooted devices

Only works if the app opts into user CAs (`network_security_config` with
`<certificates src="user"/>`). Otherwise: repackage the APK with that config,
re-sign, reinstall - which breaks the original signature and may trip integrity
checks. Root is the cleaner path.

---

## Step 3: name resolution

The app must resolve `HOST` to something that reaches Burp.

**Rooted:** bind-mount a hosts file (Android runs netd, so `/etc/hosts` is a
symlink to `/system/etc/hosts`).

```sh
# on device as root
cp /system/etc/hosts /data/local/tmp/hosts
echo "<PC_IP> <HOST>" >> /data/local/tmp/hosts
chcon u:object_r:system_file:s0 /data/local/tmp/hosts
mount -o bind /data/local/tmp/hosts /system/etc/hosts
```

**Unrooted:** Wi-Fi → static IP → DNS 1 = a DNS server on the PC (dnsmasq) that
maps `HOST` to `PC_IP`.

**Gotchas:**

- Bring **Wi-Fi up first**. Android's resolver initialises once; if hosts was
  edited while Wi-Fi was down, reboot or toggle Wi-Fi.
- `ping <HOST>` is an unreliable test (it may use a different path). Test with a
  real `getaddrinfo` (a 10-line Java harness on `/data/local/tmp` works well).
- If the app hardcodes an **IP** instead of a hostname, hosts is useless - use
  Path A, which redirects by port regardless of destination.

---

## Step 4: Burp listener

`Proxy → Proxy settings → Proxy listeners → Add`

| Setting | Value |
|---|---|
| Binding | `127.0.0.1` (Path A) / `All interfaces` (Path B) |
| Port | **exactly `PORT`** |
| Request handling | Support invisible proxying: on |

In invisible-proxy mode Burp derives the upstream from
**SNI host + listener port**. If the app talks to `:8443`, you need a listener on
`:8443`. Flattening `8443 → 8080` makes Burp dial `host:8080` upstream and fail.
(`443 → 8080` is the one special case Burp infers correctly.)

Also make sure no global proxy is set, or traffic gets double-proxied:

```powershell
adb shell settings delete global http_proxy
```

---

## Step 5: choose a transport path

### Path A: USB + iptables (most reliable)

Works regardless of Wi-Fi, DNS, subnet, or hardcoded IPs. Requires root.

```powershell
adb reverse tcp:<PORT> tcp:<PORT>
adb push device/setup_redirect.sh /data/local/tmp/
adb shell su -c 'sh /data/local/tmp/setup_redirect.sh <PKG> <PORT>'
```

The script redirects the app UID's TCP traffic on `<PORT>` to the device's own
loopback, where `adb reverse` hands it to the PC.

### Path B: direct over Wi-Fi (simplest, no USB after setup)

Hosts entry → `PC_IP`, Burp bound to **all interfaces**, and that's it. No
iptables at all. Needs the PC firewall open and both devices on the same LAN.

### Path C: Android Wi-Fi proxy

Only if the app honours the system proxy. Flutter's `dart:io` does **not**
(returns `DIRECT`), so this path is useless for Flutter - but works for many
native/OkHttp apps and WebViews.

---

## Step 6: verify end to end

```powershell
# 1. Are rules matching?
adb shell su -c 'iptables -t nat -L OUTPUT -n -v'

# 2. Is Burp actually dialling the backend?
Get-NetTCPConnection -RemotePort <PORT> |
  Where-Object State -in 'Established','CloseWait' |
  Select-Object LocalPort,RemoteAddress,RemotePort,State,OwningProcess

# 3. Any TLS errors in the app?
adb logcat -d | Select-String 'HandshakeException|CERTIFICATE_VERIFY_FAILED|SocketException'
```

Success looks like: packet counters increasing, Burp's PID holding a connection
to the backend IP, no handshake errors, and requests appearing in
`Proxy → HTTP history`.

---

## Step 7: teardown

```powershell
adb shell su -c 'sh /data/local/tmp/teardown.sh <PKG> <PORT>'
adb reverse --remove-all
```

Optionally unmount hosts and the CA:

```powershell
adb shell su -c 'umount /system/etc/hosts; umount /system/etc/security/cacerts'
```

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Rule counters stay at `0` | Wrong UID (app reinstalled) | Re-read UID, rebuild rules |
| Counters rise, Burp shows nothing | Listener missing/wrong port | Add listener on the **exact** port |
| Counters rise, HTTP history empty | Invisible proxying off | Burp sees raw TLS as garbage → tick the box |
| `CERTIFICATE_VERIFY_FAILED` | CA not in **system** store | Re-check hash filename, mount path, API 34+ APEX |
| `HandshakeException` after CA is trusted | Certificate pinning | Needs Frida / VM-service patch, not just CA |
| App says "no internet" | Its own reachability check failed | Bring Wi-Fi up; some apps ping 8.8.8.8 |
| Works on one port, not another | Listener port mismatch | One listener per destination port |
| Works, then dies after reinstall | UID changed | Rebuild rules for new UID |
| Android 14+ ignores the CA | Conscrypt APEX | Bind into `/apex/com.android.conscrypt/cacerts` |
| Nothing in history but app works | Traffic is QUIC/HTTP3 (UDP 443) | Block UDP 443 for the UID to force TCP |

---

## Flutter notes

- `dart:io` **ignores** the Android proxy setting - that is the single biggest
  gotcha. Use Path A or Path B, never Path C.
- The debug build exposes the **Dart VM service**, which is invaluable when
  pinning or RASP blocks you:

  ```powershell
  adb logcat -d | Select-String 'Dart VM service is listening'
  adb forward tcp:<VM_PORT> tcp:<VM_PORT>
  ```

  Then attach DevTools / `flutter attach`.
- Debug builds contain `assets/flutter_assets/kernel_blob.bin` and no
  `lib/arm64-v8a/libapp.so`. Release builds contain `libapp.so` (AOT) and no
  kernel blob. Checking this tells you which one you installed.
- Dart-side "security" checks (Frida, Xposed, emulator, VPN, pinning strings) are
  visible as plain strings inside `kernel_blob.bin` - `strings` is often enough to
  enumerate them.
- A release build cannot be debugged and gives you no VM service. If the app has
  no pinning (verify first!), the release build is fine for traffic capture.

---

## Reinstall rule

**Every reinstall creates a new UID.** Any per-UID firewall rule silently stops
matching. Always:

1. `adb shell dumpsys package <PKG> | Select-String 'userId='`
2. Re-run `setup_redirect.sh` with the new UID

---

## Device scripts

```text
device/setup_redirect.sh        per-app iptables redirect (Path A)
device/install_ca_once.sh       one-shot system CA bind mount
device/teardown.sh              remove redirect rules
device/burp_ca_module/          Magisk module skeleton (persistent CA)
```

Push `.sh` files, then run them as root. If a script fails with `not found` or
stray `\r` errors, strip CRLF first:

```powershell
adb shell su -c "sed -i 's/\r$//' /data/local/tmp/setup_redirect.sh"
```
