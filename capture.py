#!/usr/bin/env python3
# Copyright (c) 2026 Nyxarion. All rights reserved.
"""Quickstart for flutter-burp-autoroute: detect device, install CA, start daemon."""
import argparse
import os
import re
import shlex
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
HELPERS = os.path.join(HERE, "helpers")
if HELPERS not in sys.path:
    sys.path.insert(0, HELPERS)

import burp_ca          # noqa: E402
import auto_tunnels as at   # noqa: E402
import start_auto_tunnels as sat   # noqa: E402

STATE = os.path.join(HERE, "state")
LOGS = os.path.join(HERE, "logs")
PIDFILE = os.path.join(STATE, "auto_tunnels.pid")
IGNORE_RX = getattr(at, "IGNORE_PACKAGE_RX", re.compile(r"^(android|com\.android\.(systemui|settings|launcher\d*))$"))


import ui  # noqa: E402

COLOR = ui.COLOR
paint = ui.paint
TOTAL_STEPS = 6
TAG_KINDS = {"[ok]": "ok", "[warn]": "warn", "[fail]": "fail", "[info]": "info", "[cmd]": "cmd"}


def say(msg=""):
    """Print one line. Lines starting with [ok]/[warn]/[fail]/[info]/[cmd] become
    status lines, indented lines become dimmed details."""
    msg = str(msg)
    for tag, kind in TAG_KINDS.items():
        if msg.startswith(tag):
            ui.line(kind, msg[len(tag):].strip())
            return
    if msg.startswith("notice:"):
        parts = msg[len("notice:"):].strip().splitlines()
        ui.line("warn", parts[0].strip())
        for extra in parts[1:]:
            ui.line("detail", extra.strip())
        return
    if msg.startswith("       "):
        ui.line("detail", msg.strip())
        return
    ui._write(msg)


def port_open(host, port, timeout=0.6):
    try:
        s = socket.create_connection((host, int(port)), timeout=timeout)
        s.close()
        return True
    except Exception:
        return False


def parse_candidates(text):
    out = []
    for part in (text or "").split(","):
        part = part.strip()
        if not part:
            continue
        if ":" in part:
            h, p = part.rsplit(":", 1)
            try:
                out.append((h or "127.0.0.1", int(p)))
            except ValueError:
                pass
        else:
            try:
                out.append(("127.0.0.1", int(part)))
            except ValueError:
                pass
    return out


def step(n, title):
    ui.step(n, TOTAL_STEPS, title)


def show_cmd(text):
    ui.line("cmd", text)


def banner(mode):
    ui.banner("Flutter & Android traffic into Burp Suite",
              "mode: %s   kit: %s" % (mode, HERE))


def invisible_proxying(host, port, timeout=3.0):
    """Return True if the Burp listener accepts non-proxy requests (invisible
    proxying on), False if it rejects them, None if it could not be checked.

    The probe sends a plain origin-form request. With invisible proxying off,
    Burp answers that the first line did not contain an absolute URL. With it
    on, Burp tries the upstream named in Host (a closed local port), fails fast
    and answers with a different error. Nothing leaves the laptop."""
    req = (b"GET / HTTP/1.1\r\nHost: 127.0.0.1:9\r\n"
           b"User-Agent: flutter-burp-autoroute-probe\r\nConnection: close\r\n\r\n")
    try:
        s = socket.create_connection((host, int(port)), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(req)
        data = b""
        while len(data) < 8192:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        s.close()
    except Exception:
        return None
    if not data:
        return None
    return b"absolute url" not in data.lower()


def pick_package(pkgs, running, forced=False):
    """Ask which installed third-party app to capture. Enter keeps auto mode."""
    order = running + [p for p in pkgs if p not in running]
    say("")
    title = "choose the app to capture:" if forced else "no app is in the foreground. choose the app to capture:"
    say("   " + paint(title, "1"))
    say("   %s  %s" % (paint(" 0", "1;36"), ui.dim("auto - follow whatever app you open on the device")))
    for i, p in enumerate(order, 1):
        mark = paint("  (running)", "32") if p in running else ""
        say("   %s  %s%s" % (paint("%2d" % i, "1;36"), p, mark))
    while True:
        try:
            ans = input("   select [0]: ").strip()
        except (EOFError, KeyboardInterrupt):
            say("")
            return "auto"
        if ans in ("", "0"):
            return "auto"
        if ans.isdigit() and 1 <= int(ans) <= len(order):
            return order[int(ans) - 1]
        if ans in order:
            return ans
        say("[warn] enter a number from the list, or press Enter for auto")


WATCH_RULES = [
    # (regex on the daemon log message, kind, format)
    (r"package (?:switched: \S+ -> |auto-detected[^:]*: )(\S+)", "app", "{0}"),
    (r"discovered target (\S+) \(", "found", "{0}"),
    (r"discovered port (\d+) via", "found", "port {0} (name comes from SNI/Host)"),
    (r"hosts mapping updated: (.+)", "hosts", "{0} -> 127.0.0.1 on the device"),
    (r"added adb reverse tcp:(\d+)", "tunnel", "device :{0} -> laptop :{0}"),
    (r"added iptables redirect uid \d+ :(\d+) -> :(\d+)", "tunnel", "redirect :{0} -> Burp :{1}"),
    (r"started bridge listener 127\.0\.0\.1:(\d+)", "tunnel", "bridge :{0} -> Burp :8083"),
    (r"bridge :\d+ (\S+:\d+) no response from backend", "error",
     "{0}: reached Burp but the backend did not answer (VPN down? wrong host?)"),
    (r"bridge :\d+ (\S+:\d+) connect via burp failed", "error", "{0}: could not reach Burp"),
    (r"bridge :\d+ (\S+:\d+) via burp \S+ .*\b200\b", "session", "session to {0} established, traffic -> Burp"),
    (r"bridge :\d+ (\S+:\d+) via burp \S+ (HTTP/\S.*)", "error", "{0}: Burp refused ({1})"),
    (r"bridge :\d+ connection without SNI/Host.*dropped", "warn", "a connection had no hostname and was dropped"),
    (r"(notice: burp is not listening.*)", "warn", "{0}"),
    (r"((?:bridge|hosts|dnat|listener|iptables|adb reverse|burp ca).*fail.*)", "warn", "{0}"),
    (r"(no foreground third-party app detected.*)", "warn", "{0}"),
]
WATCH_STYLE = {
    "app":     ("1;35", "app    "),
    "found":   ("1;36", "found  "),
    "hosts":   ("36",   "hosts  "),
    "tunnel":  ("1;34", "tunnel "),
    "session": ("1;32", "session"),
    "error":   ("1;31", "error  "),
    "warn":    ("1;33", "warning"),
}


def watch(log_path):
    """Follow the daemon log and show what it does, until Ctrl+C."""
    compiled = [(re.compile(r), k, f) for r, k, f in WATCH_RULES]
    recent = {}
    say("")
    say("   " + ui.bold("live view") + ui.dim("  (Ctrl+C leaves the view; capture keeps running)"))
    say("")
    pos = os.path.getsize(log_path) if os.path.exists(log_path) else 0
    try:
        while True:
            if not os.path.exists(log_path):
                time.sleep(1.0)
                continue
            with open(log_path, encoding="utf-8", errors="replace") as f:
                f.seek(pos)
                chunk = f.read()
                pos = f.tell()
            for raw in chunk.splitlines():
                msg = raw[20:] if len(raw) > 20 and raw[4] == "-" else raw
                for rx, kind, fmt in compiled:
                    m = rx.search(msg)
                    if m:
                        text = fmt.format(*m.groups())
                        now = time.time()
                        # collapse the same line repeated within 20s (sessions
                        # reconnect many times) - show it again only with a count.
                        key = (kind, text)
                        prev = recent.get(key)
                        if prev and now - prev[0] < 20:
                            recent[key] = (now, prev[1] + 1)
                            break
                        recent[key] = (now, 1)
                        code, label = WATCH_STYLE[kind]
                        say("   %s %s  %s" % (ui.dim(time.strftime("%H:%M:%S")),
                                              paint(label, code), text))
                        break
            with ui.spin("watching the app"):
                time.sleep(1.0)
    except KeyboardInterrupt:
        say("")
        say("[info] left the live view. capture is still running; 'python capture.py --cleanup' when done")


MENU = [
    ("start", "capture traffic from whatever app you open on the device"),
    ("app", "pick one installed app and capture only that app"),
    ("status", "show the daemon, tunnels and redirect rules"),
    ("stop", "stop the background daemon, keep the device setup"),
    ("cleanup", "stop everything and restore the device"),
    ("cleanup-ca", "same as cleanup, and also remove the Burp CA"),
]


def main_menu(args):
    """Interactive menu shown when capture.py runs with no arguments."""
    ui.banner("Flutter & Android traffic into Burp Suite", "what do you want to do?")
    say("")
    for i, (name, desc) in enumerate(MENU, 1):
        say("   %s  %s %s" % (paint("%d" % i, "1;36"), paint("%-11s" % name, "1"), ui.dim(desc)))
    say("   %s  %s" % (paint("0", "1;36"), paint("exit", "1")))
    say("")
    names = [m[0] for m in MENU]
    while True:
        try:
            ans = input("   choose [1]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            say("")
            return None
        if ans == "":
            ans = "1"
        if ans in ("0", "exit", "q"):
            return None
        if ans.isdigit() and 1 <= int(ans) <= len(MENU):
            choice = names[int(ans) - 1]
        else:
            matches = [ans] if ans in names else [n for n in names if n.startswith(ans)]
            if len(matches) != 1:
                say("[warn] type a number or a name from the list")
                continue
            choice = matches[0]
        break
    say("")
    if choice == "app":
        args.force_pick = True
    elif choice == "status":
        args.status = True
    elif choice == "stop":
        args.stop = True
    elif choice == "cleanup":
        args.cleanup = True
    elif choice == "cleanup-ca":
        args.cleanup = True
        args.remove_ca = True
    return args


def main():
    ap = argparse.ArgumentParser(
        description="flutter-burp-autoroute quickstart (Burp CA, listeners, follow-the-app daemon)")
    ap.add_argument("--serial", default="", help="adb serial (default: first attached device)")
    ap.add_argument("--package", default="auto", help="app package, or 'auto' to follow the foreground app")
    ap.add_argument("--burp", default="127.0.0.1:8083,127.0.0.1:8080",
                    help="Burp proxy candidates: explicit proxy port first, plain listener second")
    ap.add_argument("--burp-ca", default="", help="path to Burp CA (PEM/DER); default: download /cert or state\\burp_ca.der")
    ap.add_argument("--zone", default="", help="optional DNS suffix mapped to the laptop")
    ap.add_argument("--core-ports", default="", help="ports always kept by the daemon (default 8080)")
    ap.add_argument("--ttl", default="", help="seconds before an unused discovered port is pruned (default 1800)")
    ap.add_argument("--interval", default="", help="daemon poll interval in seconds (default 10)")
    ap.add_argument("--wait-burp", type=float, default=0, help="seconds to wait for Burp listeners")
    ap.add_argument("--wait-ca", type=float, default=0, help="seconds to wait for a missing Burp CA")
    ap.add_argument("--no-ca", action="store_true", help="skip Burp CA detection and install")
    ap.add_argument("--no-prompt", action="store_true", help="never ask which app to capture (for scripts)")
    ap.add_argument("--no-daemon", action="store_true", help="prepare only, do not start the background daemon")
    ap.add_argument("--foreground", action="store_true", help="run the daemon in the foreground")
    ap.add_argument("--status", action="store_true", help="show daemon status")
    ap.add_argument("--stop", action="store_true", help="stop the background daemon")
    ap.add_argument("--cleanup", action="store_true", help="stop the daemon and restore device state: adb reverses, nat REDIRECT/DNAT rules for the app uid (including ones added by hand), the device-wide DNS redirect, IPv6 on wlan0, hosts mount")
    ap.add_argument("--remove-ca", action="store_true", help="with --cleanup, also unmount kit CA bind mounts")
    args = ap.parse_args()
    args.force_pick = False
    args.menu_shown = False
    if len(sys.argv) == 1 and sys.stdin.isatty():
        args = main_menu(args)
        if args is None:
            return 0
        args.menu_shown = True

    if args.remove_ca and not args.cleanup:
        ap.error("--remove-ca requires --cleanup")

    if args.cleanup:
        cmd = [sys.executable, os.path.join(HELPERS, "start_auto_tunnels.py"), "--cleanup"]
        if args.remove_ca:
            cmd.append("--remove-ca")
        if args.serial:
            cmd += ["--serial", args.serial]
        if args.package:
            cmd += ["--package", args.package]
        return subprocess.call(cmd)
    if args.status:
        return subprocess.call([sys.executable, os.path.join(HELPERS, "start_auto_tunnels.py"), "--status"])
    if args.stop:
        return subprocess.call([sys.executable, os.path.join(HELPERS, "start_auto_tunnels.py"), "--stop"])

    os.makedirs(STATE, exist_ok=True)
    os.makedirs(LOGS, exist_ok=True)
    mode = "auto" if args.package in ("", "auto") else "package"
    if args.menu_shown:
        say("  " + ui.dim("mode: %s   kit: %s" % (mode, HERE)))
    else:
        banner(mode)

    step(1, "Environment")
    say("[ok] python: %s (%s)" % (sys.executable, sys.version.split()[0]))

    adb_path = at.find_adb()
    if not adb_path:
        say("[fail] adb not found. install android platform-tools and add it to PATH,")
        say("       or place adb.exe under %LOCALAPPDATA%\\Android\\Sdk\\platform-tools.")
        return 1
    say("[ok]   adb: %s" % adb_path)

    def adb_raw(*a, timeout=20):
        try:
            r = subprocess.run([adb_path] + list(a), capture_output=True, timeout=timeout,
                               creationflags=at.NO_WINDOW)
            return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace").strip()
        except subprocess.TimeoutExpired:
            return 124, "timeout"
        except Exception as exc:
            return 125, repr(exc)

    step(2, "Device")
    show_cmd("adb devices")
    with ui.spin("looking for a device"):
        rc, out = adb_raw("devices")
    devs = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            devs.append(parts[0])
        elif len(parts) >= 2 and parts[1] in ("unauthorized", "offline"):
            say("[warn] device %s is %s - unlock it and accept the usb debugging prompt" % (parts[0], parts[1]))
    if not devs:
        say("[fail] no adb device in 'device' state. plug in the phone or tablet, enable usb debugging,")
        say("       and accept the prompt on the device (adb devices).")
        return 1
    serial = args.serial if args.serial else devs[0]
    if serial not in devs:
        say("[fail] serial %s not attached (attached: %s)" % (serial, ", ".join(devs)))
        return 1
    say("[ok]   serial: %s" % serial)

    def adb(*a, timeout=20):
        return adb_raw("-s", serial, *a, timeout=timeout)

    def sh(cmd, timeout=20):
        return adb("shell", cmd, timeout=timeout)

    su_prefix = None
    show_cmd("adb -s %s shell su -M -c 'id'" % serial)
    for pfx in ("su -M -c", "su -c"):
        with ui.spin("checking root"):
            rc, out = adb("shell", pfx + " id", timeout=10)
        if rc == 0 and "uid=0" in out:
            su_prefix = pfx
            break
    if su_prefix:
        say("[ok]   root: yes (%s)" % su_prefix)
    rc_m, model = adb("shell", "getprop ro.product.model", timeout=8)
    rc_a, api = adb("shell", "getprop ro.build.version.sdk", timeout=8)
    rc_r, rel = adb("shell", "getprop ro.build.version.release", timeout=8)
    if rc_m == 0 and rc_a == 0:
        say("       %s - Android %s (API %s)" % (model.strip(), rel.strip(), api.strip()))
        try:
            if int(api.strip()) >= 34:
                say("[warn] Android 14+ keeps system CAs in the Conscrypt APEX; CA trust is experimental here.")
        except ValueError:
            pass
    else:
        say("[warn] root: no working su (tried 'su -M -c' and 'su -c')")
        say("       system CA install, per-uid redirects, and hosts mapping need root.")

    def su(cmd, timeout=25):
        if not su_prefix:
            return 1, "no working su"
        return adb("shell", su_prefix + " " + shlex.quote(cmd), timeout=timeout)

    step(3, "Target app")
    package_arg = (args.package or "auto").strip()
    package = package_arg
    if package == "auto":
        detected = None
        dout = ""
        if not args.force_pick:
            with ui.spin("finding the app in the foreground"):
                rc, dout = sh("dumpsys activity activities | grep -m1 ResumedActivity; "
                              "dumpsys window windows | grep -m1 mCurrentFocus", timeout=12)
        for m in re.finditer(r"u\d+\s+([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)/", dout):
            detected = m.group(1)
            break
        if not detected or IGNORE_RX.match(detected):
            detected = None
            for m in re.finditer(r"([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)/", dout):
                c = m.group(1)
                if not IGNORE_RX.match(c):
                    detected = c
                    break
        if detected and not IGNORE_RX.match(detected):
            package = detected
            say("[ok]   target app (foreground): %s" % package)
        else:
            rc, pout = sh("pm list packages -3", timeout=12)
            pkgs = sorted(l.split(":", 1)[1].strip() for l in pout.splitlines() if l.startswith("package:"))
            running = []
            if pkgs:
                rc2, ps = sh("ps -A -o NAME", timeout=10)
                lines = set(ps.split())
                running = [p for p in pkgs if p in lines]
            if pkgs and not args.no_prompt and sys.stdin.isatty():
                package = pick_package(pkgs, running, forced=args.force_pick)
                if package == "auto":
                    say("[ok]   target app: auto (follows the app you open on the device)")
                else:
                    say("[ok]   target app (selected): %s" % package)
                    package_arg = package
            elif len(running) == 1:
                package = running[0]
                say("[ok]   target app: auto (running now: %s; the daemon follows the app in the foreground)" % package)
            else:
                say("[warn] no foreground third-party app detected.")
                if running:
                    say("       running third-party apps: %s" % ", ".join(running[:8]))
                say("       open the target app now; the daemon will auto-detect it (or pass --package <name>).")
                package = "auto"
    else:
        say("[ok]   target app (fixed): %s" % package)

    step(4, "Burp listeners")
    cands = parse_candidates(args.burp)
    burp_ports = sorted({p for _, p in cands})
    # The first candidate is the explicit proxy used by the bridge, the last one
    # is the plain listener that receives redirected traffic.
    explicit = cands[0] if len(cands) > 1 else None
    plain = cands[-1] if cands else None
    interactive = sys.stdin.isatty() and not args.no_prompt

    def check_burp():
        """Return a list of (problem, fix lines). Prints what is fine."""
        problems = []
        with ui.spin("looking for Burp listeners"):
            up = [(h, p) for h, p in cands if port_open(h, p)]
        if plain and plain not in up:
            problems.append(("no Burp listener on %s:%d" % plain, [
                "Burp > Proxy > Proxy settings > Proxy listeners > Add",
                "bind to %s:%d, then Request handling > tick 'Support invisible proxying'" % plain]))
        else:
            say("[ok]   listener %s:%d (redirected traffic)" % plain)
            with ui.spin("testing invisible proxying"):
                inv = invisible_proxying(*plain)
            if inv is False:
                problems.append(("'Support invisible proxying' is off on %s:%d" % plain, [
                    "without it the app shows a network error and HTTP history stays empty",
                    "Burp > Proxy > Proxy settings > select %s:%d > Edit" % plain,
                    "Request handling > tick 'Support invisible proxying' > OK"]))
            elif inv is True:
                say("[ok]   invisible proxying is on")
            else:
                say("[info] could not test invisible proxying; make sure it is ticked")
        if explicit and explicit not in up:
            problems.append(("no Burp listener on %s:%d" % explicit, [
                "needed for apps that use ports above 1024 (8443, 9000, ...)",
                "Burp > Proxy > Proxy settings > Proxy listeners > Add",
                "bind to %s:%d, default settings" % explicit]))
        elif explicit:
            say("[ok]   listener %s:%d (high ports)" % explicit)
        return problems

    problems = check_burp()
    while problems:
        for title, fix in problems:
            say("[warn] " + title)
            for i, f in enumerate(fix, 1):
                say("       %s" % f)
        if not interactive:
            if args.wait_burp > 0:
                with ui.spin("waiting up to %ds for Burp" % int(args.wait_burp)):
                    deadline = time.time() + args.wait_burp
                    while time.time() < deadline and any(not port_open(*c) for c in cands):
                        time.sleep(2.0)
                args.wait_burp = 0
                problems = check_burp()
                continue
            say("[info] continuing; the daemon keeps retrying until Burp is ready")
            break
        say("")
        try:
            ans = input("   fix it in Burp, then press Enter to check again (s = skip): ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            say("")
            break
        if ans == "s":
            say("[info] skipped; the daemon keeps retrying until Burp is ready")
            break
        problems = check_burp()

    step(5, "Burp CA")
    if args.no_ca:
        say("[info] burp CA install skipped (--no-ca)")
    elif not su_prefix:
        say("[warn] burp CA install skipped: root is required to write the system CA store.")
    else:
        with ui.spin("downloading the Burp CA and installing it on the device"):
            res = burp_ca.ensure_installed(
                adb=lambda *a, timeout=25: adb(*a, timeout=timeout),
                su=su, sh=sh, log=lambda m: say("       " + str(m)),
                kit_root=HERE, burp_ports=burp_ports,
                user_ca=(args.burp_ca or None), fetch=True)
        deadline = time.time() + max(0.0, args.wait_ca)
        while not res.get("ok") and time.time() < deadline:
            time.sleep(3.0)
            res = burp_ca.ensure_installed(
                adb=lambda *a, timeout=25: adb(*a, timeout=timeout),
                su=su, sh=sh, log=lambda m: say("       " + str(m)),
                kit_root=HERE, burp_ports=burp_ports,
                user_ca=(args.burp_ca or None), fetch=True)
        if res.get("ok") and res.get("installed"):
            say("[ok]   burp CA installed and verified on device (hash %s, source: %s)"
                % (res.get("hash"), res.get("source")))
        elif res.get("ok"):
            say("[warn] burp CA found (hash %s) but install failed: %s"
                % (res.get("hash"), res.get("install_message") or res.get("message")))
        else:
            say("[warn] Burp CA not found")
            say("       open Burp (with the 8080 listener) and run again, or save the CA in DER")
            say("       format as %s, or pass --burp-ca <file>" % os.path.join("state", "burp_ca.der"))

    step(6, "Background daemon")
    daemon_args = [sys.executable, os.path.join(HELPERS, "auto_tunnels.py"),
                   "--kit-root", HERE, "--package", package_arg]
    if serial:
        daemon_args += ["--serial", serial]
    if args.zone:
        daemon_args += ["--zone", args.zone]
    if args.burp:
        daemon_args += ["--burp", args.burp]
    if args.burp_ca:
        daemon_args += ["--burp-ca", args.burp_ca]
    if args.core_ports:
        daemon_args += ["--core-ports", args.core_ports]
    if args.ttl:
        daemon_args += ["--ttl", args.ttl]
    if args.interval:
        daemon_args += ["--interval", args.interval]

    if args.foreground:
        return subprocess.call(daemon_args, cwd=HERE)

    if args.no_daemon:
        say("[info] --no-daemon: environment prepared, daemon not started.")
        return 0

    # A daemon left over from an earlier run follows whatever it was started
    # with. Restart it so the app chosen now is the one that gets captured.
    pid = sat.read_pid()
    if pid and sat.pid_alive(pid):
        # Cleanup stops it and removes its rules, reverses and hosts mount (the
        # CA stays). The new daemon re-creates what the new target needs.
        with ui.spin("stopping the previous run and removing its rules"):
            subprocess.run([sys.executable, os.path.join(HELPERS, "auto_tunnels.py"),
                            "--kit-root", HERE, "--serial", serial, "--cleanup"],
                           cwd=HERE, capture_output=True, timeout=120,
                           creationflags=at.NO_WINDOW)
            for _ in range(20):
                if not sat.pid_alive(pid):
                    break
                time.sleep(0.25)
        say("[info] replaced the daemon from the previous run (pid %d)" % pid)
    flags = (0x00000200 | 0x08000000) if os.name == "nt" else 0
    with open(os.path.join(LOGS, "auto_tunnels.boot.log"), "ab") as boot:
        p = subprocess.Popen(daemon_args, cwd=HERE, stdin=subprocess.DEVNULL,
                             stdout=boot, stderr=boot, creationflags=flags, close_fds=True)
    with ui.spin("starting the background daemon"):
        time.sleep(1.5)
    if sat.pid_alive(p.pid):
        say("[ok]   auto_tunnels started in background (pid %d)" % p.pid)
    else:
        say("[warn] auto_tunnels exited immediately - see %s" % os.path.join(LOGS, "auto_tunnels.boot.log"))

    say("")
    ui.rule()
    ui.route_animation()
    say("   " + paint("READY", "1;32"))
    ui.rule()
    say("")
    say("   " + ui.bold("now:"))
    say("   1. open %s on the device" % (ui.bold(package_arg) if package_arg != "auto" else "the app"))
    say("   2. use it: log in, open screens, press buttons")
    say("   3. watch Burp > Proxy > HTTP history")
    say("   4. when you finish: " + ui.bold("python capture.py --cleanup"))
    if sys.stdin.isatty() and sys.stdout.isatty() and not args.no_prompt:
        watch(os.path.join(LOGS, "auto_tunnels.log"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
