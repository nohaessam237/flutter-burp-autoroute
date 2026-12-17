#!/usr/bin/env python3
# Copyright (c) 2026 Nyxarion. All rights reserved.
"""Start, stop, check, or clean up the auto_tunnels daemon."""
import argparse
import ctypes
import os
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
STATE = os.path.join(KIT, "state")
PIDFILE = os.path.join(STATE, "auto_tunnels.pid")
SCRIPT = os.path.join(HERE, "auto_tunnels.py")


def pid_alive(pid):
    if not pid:
        return False
    try:
        if os.name == "nt":
            SYNCHRONIZE = 0x00100000
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            h = ctypes.windll.kernel32.OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not h:
                return False
            code = ctypes.c_ulong()
            ok = ctypes.windll.kernel32.GetExitCodeProcess(h, ctypes.byref(code))
            ctypes.windll.kernel32.CloseHandle(h)
            return bool(ok) and code.value == 259
        os.kill(int(pid), 0)
        return True
    except Exception:
        return False


def read_pid():
    try:
        with open(PIDFILE) as fh:
            return int(fh.read().strip())
    except Exception:
        return None


def stop_daemon():
    """Stop the background daemon and return true if a live process was stopped."""
    pid = read_pid()
    stopped = False
    if pid and pid_alive(pid):
        if os.name == "nt":
            subprocess.call(["taskkill", "/F", "/PID", str(pid)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            try:
                os.kill(pid, signal.SIGTERM)
            except Exception:
                pass
        stopped = True
    try:
        os.remove(PIDFILE)
    except Exception:
        pass
    return stopped


def main():
    ap = argparse.ArgumentParser(description="start, stop, check, or clean up the background capture daemon")
    ap.add_argument("--serial", default="", help="adb serial (default: first attached device)")
    ap.add_argument("--package", default="auto",
                    help="app package to follow, or 'auto' for the foreground third-party app")
    ap.add_argument("--zone", default="", help="optional DNS suffix mapped to the laptop")
    ap.add_argument("--burp", default="", help="Burp proxy candidates, e.g. 127.0.0.1:8083,127.0.0.1:8080")
    ap.add_argument("--burp-ca", default="", help="path to Burp CA (PEM/DER); default: auto or state\\burp_ca.der")
    ap.add_argument("--ttl", default="", help="seconds before an unused discovered port is pruned")
    ap.add_argument("--core-ports", default="", help="ports always kept by the daemon (default 8080)")
    ap.add_argument("--interval", default="", help="poll interval in seconds (default 10)")
    ap.add_argument("--status", action="store_true", help="show daemon status")
    ap.add_argument("--stop", action="store_true", help="stop the background daemon")
    ap.add_argument("--cleanup", action="store_true", help="stop the daemon and restore device state: adb reverses, nat REDIRECT/DNAT rules for the app uid (including ones added by hand), the device-wide DNS redirect, IPv6 on wlan0, hosts mount")
    ap.add_argument("--remove-ca", action="store_true", help="with --cleanup, also unmount kit CA bind mounts")
    ap.add_argument("--foreground", action="store_true", help="run the daemon in the foreground")
    a = ap.parse_args()

    if a.remove_ca and not a.cleanup:
        ap.error("--remove-ca requires --cleanup")

    if a.cleanup:
        args = [sys.executable, SCRIPT, "--kit-root", KIT, "--cleanup"]
        if a.remove_ca:
            args.append("--remove-ca")
        if a.serial:
            args += ["--serial", a.serial]
        if a.package:
            args += ["--package", a.package]
        return subprocess.call(args)

    if a.status:
        cmd = [sys.executable, SCRIPT, "--kit-root", KIT, "--status"]
        if a.serial:
            cmd += ["--serial", a.serial]
        subprocess.call(cmd)
        pid = read_pid()
        print("daemon alive:", pid_alive(pid), "(pid %s)" % pid)
        return 0

    if a.stop:
        pid = read_pid()
        if stop_daemon():
            print("stopped pid", pid)
        else:
            print("daemon not running")
        return 0

    args = [sys.executable, SCRIPT, "--kit-root", KIT, "--package", a.package]
    if a.zone:
        args += ["--zone", a.zone]
    if a.serial:
        args += ["--serial", a.serial]
    if a.burp:
        args += ["--burp", a.burp]
    if a.burp_ca:
        args += ["--burp-ca", a.burp_ca]
    if a.ttl:
        args += ["--ttl", a.ttl]
    if a.core_ports:
        args += ["--core-ports", a.core_ports]
    if a.interval:
        args += ["--interval", a.interval]

    if a.foreground:
        return subprocess.call(args)

    pid = read_pid()
    if pid and pid_alive(pid):
        print("auto_tunnels already running (pid %d)" % pid)
        print("log:", os.path.join(KIT, "logs", "auto_tunnels.log"))
        return 0

    flags = 0
    if os.name == "nt":
        # no visible console; child adb processes inherit the hidden console
        flags = 0x00000200 | 0x08000000
    with open(os.path.join(KIT, "logs", "auto_tunnels.boot.log"), "ab") as out:
        p = subprocess.Popen(args, cwd=KIT, stdin=subprocess.DEVNULL,
                             stdout=out, stderr=out, creationflags=flags, close_fds=True)
    time.sleep(1.2)
    print("started auto_tunnels pid", p.pid, "alive" if pid_alive(p.pid) else "exited")
    print("log:", os.path.join(KIT, "logs", "auto_tunnels.log"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
